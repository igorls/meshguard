//! meshguard control socket — cross-platform IPC for daemon queries and messaging.
//!
//! On Linux: Unix domain socket at /run/meshguard/meshguard.sock
//! On Windows: Named pipe at \\.\pipe\meshguard
//! Override both listener bind and CLI connect with MESHGUARD_CONTROL_PATH
//! (no fallback to the default socket when the env var is set).
//!
//! Protocol: newline-delimited text commands, JSON responses.
//!
//! Commands:
//!   PEERS\n                       → JSON array of alive peers with mesh IPs
//!   RELOAD\n                      → re-read trust lists (daemon owner only)
//!   STATUS\n                      → JSON object with daemon status summary
//!                                      (with relay counters when forwarding)
//!   STOP\n                        → request graceful daemon shutdown
//!   MSGS\n                        → JSON object with queued legacy message count and previews
//!   RECV [timeout_ms]\n           → Pops oldest *legacy* message; returns JSON
//!   SEND <pubkey> <msg>\n         → Encrypts unframed 0x50/Noise plaintext and sends
//!   APPSEND <pubkey> <ch> <msg>\n → Encrypts MGAPP1-framed 0x50/Noise plaintext and sends
//!   APPRECV <channel>\n           → Pops oldest message from that application channel only
//!   APPINFO\n                     → {"protocol":1,"maxPayload":<conservative framed max>,"transfers":1}
//!
//! Verified bulk transfers (owner only on Unix; see services/transfers.zig):
//!   XFERINFO\n                              → limits
//!   XFERLISTEN <ch> <max_bytes>\n           → accept incoming offers on a channel
//!   XFEROFFER <pk> <ch> <size> <sha256> [meta_b64]\n → {"ok":true,"id":"<32 hex>"}
//!   XFERPUT <id> <offset> <b64>\n           → stage bytes (contiguous offsets)
//!   XFERSTART <id>\n                        → verify the staged hash and send
//!   XFERSTATUS <id>\n                       → sender progress and outcome
//!   XFERRECV <ch>\n                         → oldest verified, unreleased incoming transfer
//!   XFERGET <id> <offset> <len>\n           → base64 bytes of a verified transfer
//!   XFERDONE <id>\n                         → release a finished transfer
//!   XFERCANCEL <id>\n                       → abandon a transfer

const std = @import("std");
const AppPacket = @import("../app_packet.zig");
const builtin = @import("builtin");
const is_windows = builtin.target.os.tag == .windows;
const is_linux = builtin.target.os.tag == .linux;
const has_getpeereid = builtin.target.os.tag == .macos or builtin.target.os.tag == .freebsd;
const posix = std.posix;
const Config = @import("../config.zig").Config;
const Membership = @import("../discovery/membership.zig");
const Ip = @import("../wireguard/ip.zig");
const messages = @import("../protocol/messages.zig");
const X25519 = std.crypto.dh.X25519;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const crypto = @import("../wireguard/crypto.zig");
const Relay = @import("../nat/relay.zig");
const RelayCore = @import("../relay/core.zig");
const app_channel = @import("../protocol/app_channel.zig");
const transfer_wire = @import("../protocol/transfer.zig");
const Transfers = @import("transfers.zig");

const unix_peer = if (has_getpeereid) struct {
    extern "c" fn getpeereid(socket: c_int, euid: *std.c.uid_t, egid: *std.c.gid_t) c_int;
} else struct {};

fn linuxSocket(domain: u32, sock_type: u32, protocol: u32) !std.posix.socket_t {
    const fd = std.c.socket(@intCast(domain), @intCast(sock_type), @intCast(protocol));
    switch (std.posix.errno(fd)) {
        .SUCCESS => return fd,
        else => |err| return std.posix.unexpectedErrno(err),
    }
}

fn setNonBlocking(fd: posix.socket_t) !void {
    const flags = posix.system.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    switch (posix.errno(flags)) {
        .SUCCESS => {},
        else => return error.SocketSetupFailed,
    }

    const rc = posix.system.fcntl(
        fd,
        posix.F.SETFL,
        @as(usize, @intCast(flags)) | @as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")),
    );
    switch (posix.errno(rc)) {
        .SUCCESS => {},
        else => return error.SocketSetupFailed,
    }
}

fn setCloexec(fd: posix.socket_t) !void {
    const flags = posix.system.fcntl(fd, posix.F.GETFD, @as(usize, 0));
    switch (posix.errno(flags)) {
        .SUCCESS => {},
        else => return error.SocketSetupFailed,
    }

    const rc = posix.system.fcntl(
        fd,
        posix.F.SETFD,
        @as(usize, @intCast(flags)) | @as(usize, std.c.FD_CLOEXEC),
    );
    switch (posix.errno(rc)) {
        .SUCCESS => {},
        else => return error.SocketSetupFailed,
    }
}

fn setNoSigpipe(fd: posix.socket_t) void {
    if (comptime builtin.target.os.tag == .macos) {
        var one: c_int = 1;
        _ = std.c.setsockopt(fd, std.c.SOL.SOCKET, std.c.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
}

fn closeSocket(fd: posix.socket_t) void {
    _ = std.c.close(fd);
}

fn zio() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn nowUnixSecs() i64 {
    return @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
}

fn nowMilliSecs() i64 {
    return @intCast(std.Io.Timestamp.now(zio(), .real).toMilliseconds());
}

fn deleteFileAbsolute(path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(zio(), path) catch {};
}

const UnixSocketAddress = struct {
    addr: posix.sockaddr.un,
    len: posix.socklen_t,
};

fn initUnixSocketAddress(path: []const u8) !UnixSocketAddress {
    var addr = std.mem.zeroes(posix.sockaddr.un);
    if (path.len >= addr.path.len) return error.NameTooLong;

    addr.family = posix.AF.UNIX;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;

    return .{
        .addr = addr,
        .len = @intCast(@offsetOf(posix.sockaddr.un, "path") + path.len + 1),
    };
}

fn writeSocket(fd: posix.socket_t, data: []const u8) void {
    const flags: u32 = if (comptime is_linux or builtin.target.os.tag == .freebsd)
        std.c.MSG.NOSIGNAL
    else
        0;
    var sent: usize = 0;
    while (sent < data.len) {
        const n = std.c.send(fd, data[sent..].ptr, data.len - sent, flags);
        if (n > 0) {
            sent += @intCast(n);
            continue;
        }
        if (n < 0 and posix.errno(n) == .INTR) continue;
        return;
    }
}

const NonBlockIoResult = union(enum) {
    bytes: usize,
    would_block,
    eof,
    failed,
};

fn readSocketNonBlocking(fd: posix.socket_t, out: []u8) NonBlockIoResult {
    if (out.len == 0) return .{ .bytes = 0 };
    var retries: usize = 0;
    while (retries < 4) : (retries += 1) {
        const n = std.c.read(fd, out.ptr, out.len);
        if (n > 0) return .{ .bytes = @intCast(n) };
        if (n == 0) return .eof;
        switch (posix.errno(n)) {
            .INTR => continue,
            .AGAIN => return .would_block,
            else => return .failed,
        }
    }
    return .would_block;
}

fn sendSocketNonBlocking(fd: posix.socket_t, data: []const u8) NonBlockIoResult {
    if (data.len == 0) return .{ .bytes = 0 };
    const flags: u32 = if (comptime is_linux or builtin.target.os.tag == .freebsd)
        std.c.MSG.NOSIGNAL
    else
        0;
    var retries: usize = 0;
    while (retries < 4) : (retries += 1) {
        const n = std.c.send(fd, data.ptr, data.len, flags);
        if (n > 0) return .{ .bytes = @intCast(n) };
        if (n == 0) return .would_block;
        switch (posix.errno(n)) {
            .INTR => continue,
            .AGAIN => return .would_block,
            else => return .failed,
        }
    }
    return .would_block;
}

fn acceptClientUnix(sock: posix.socket_t) ?posix.socket_t {
    if (comptime is_windows) unreachable;
    if (comptime is_linux) {
        var retries: usize = 0;
        while (retries < 4) : (retries += 1) {
            const rc = std.os.linux.accept4(
                sock,
                null,
                null,
                std.os.linux.SOCK.NONBLOCK | std.os.linux.SOCK.CLOEXEC,
            );
            const sgn: isize = @bitCast(rc);
            if (sgn < 0) {
                const err: posix.E = @fromBackingInt(@intCast(@as(u16, @intCast(-sgn))));
                if (err == .INTR) continue;
                return null;
            }
            return @intCast(rc);
        }
        return null;
    } else {
        var retries: usize = 0;
        while (retries < 4) : (retries += 1) {
            const client = std.c.accept(sock, null, null);
            if (client < 0) {
                if (posix.errno(client) == .INTR) continue;
                return null;
            }
            setNonBlocking(client) catch {
                closeSocket(client);
                return null;
            };
            setCloexec(client) catch {
                closeSocket(client);
                return null;
            };
            setNoSigpipe(client);
            return client;
        }
        return null;
    }
}

const UnixMuxInterest = enum(u8) {
    none = 0,
    read = 1,
    write = 2,
};

fn unixMuxCreate() posix.fd_t {
    if (comptime is_windows) unreachable;
    if (comptime is_linux) {
        const rc = std.os.linux.epoll_create1(std.os.linux.EPOLL.CLOEXEC);
        const sgn: isize = @bitCast(rc);
        if (sgn < 0) return -1;
        return @intCast(rc);
    }
    if (comptime has_getpeereid) {
        const kq = std.c.kqueue();
        if (kq < 0) return -1;
        setCloexec(kq) catch {
            closeSocket(kq);
            return -1;
        };
        return kq;
    }
    return -1;
}

fn unixMuxAdd(mux_fd: posix.fd_t, fd: posix.socket_t, interest: UnixMuxInterest) bool {
    if (comptime is_windows) unreachable;
    if (mux_fd < 0 or interest == .none) return false;
    if (comptime is_linux) {
        const io_ev: u32 = if (interest == .read) std.os.linux.EPOLL.IN else std.os.linux.EPOLL.OUT;
        var ev = std.os.linux.epoll_event{
            .events = io_ev | std.os.linux.EPOLL.ERR | std.os.linux.EPOLL.HUP,
            .data = .{ .fd = fd },
        };
        const rc = std.os.linux.epoll_ctl(mux_fd, std.os.linux.EPOLL.CTL_ADD, fd, &ev);
        return @as(isize, @bitCast(rc)) == 0;
    }
    if (comptime has_getpeereid) {
        const filter: i16 = if (interest == .read) @as(i16, std.c.EVFILT.READ) else @as(i16, std.c.EVFILT.WRITE);
        var change = [_]std.c.Kevent{.{
            .ident = @intCast(fd),
            .filter = filter,
            .flags = std.c.EV.ADD | std.c.EV.ENABLE,
            .fflags = 0,
            .data = 0,
            .udata = 0,
        }};
        var empty: [1]std.c.Kevent = undefined;
        return std.c.kevent(mux_fd, &change, 1, &empty, 0, null) >= 0;
    }
    return false;
}

fn unixMuxUpdate(mux_fd: posix.fd_t, fd: posix.socket_t, old_interest: UnixMuxInterest, new_interest: UnixMuxInterest) bool {
    if (comptime is_windows) unreachable;
    if (mux_fd < 0 or new_interest == .none) return false;
    if (old_interest == new_interest) return true;
    if (comptime is_linux) {
        const io_ev: u32 = if (new_interest == .read) std.os.linux.EPOLL.IN else std.os.linux.EPOLL.OUT;
        var ev = std.os.linux.epoll_event{
            .events = io_ev | std.os.linux.EPOLL.ERR | std.os.linux.EPOLL.HUP,
            .data = .{ .fd = fd },
        };
        const op: u32 = if (old_interest == .none) std.os.linux.EPOLL.CTL_ADD else std.os.linux.EPOLL.CTL_MOD;
        const rc = std.os.linux.epoll_ctl(mux_fd, op, fd, &ev);
        return @as(isize, @bitCast(rc)) == 0;
    }
    if (comptime has_getpeereid) {
        var changes: [2]std.c.Kevent = undefined;
        var count: c_int = 0;
        if (old_interest != .none) {
            changes[@intCast(count)] = .{
                .ident = @intCast(fd),
                .filter = if (old_interest == .read) @as(i16, std.c.EVFILT.READ) else @as(i16, std.c.EVFILT.WRITE),
                .flags = std.c.EV.DELETE,
                .fflags = 0,
                .data = 0,
                .udata = 0,
            };
            count += 1;
        }
        changes[@intCast(count)] = .{
            .ident = @intCast(fd),
            .filter = if (new_interest == .read) @as(i16, std.c.EVFILT.READ) else @as(i16, std.c.EVFILT.WRITE),
            .flags = std.c.EV.ADD | std.c.EV.ENABLE,
            .fflags = 0,
            .data = 0,
            .udata = 0,
        };
        count += 1;
        var empty: [1]std.c.Kevent = undefined;
        return std.c.kevent(mux_fd, &changes, count, &empty, 0, null) >= 0;
    }
    return false;
}

fn unixMuxRemove(mux_fd: posix.fd_t, fd: posix.socket_t, old_interest: UnixMuxInterest) void {
    if (comptime is_windows) unreachable;
    if (mux_fd < 0 or old_interest == .none) return;
    if (comptime is_linux) {
        _ = std.os.linux.epoll_ctl(mux_fd, std.os.linux.EPOLL.CTL_DEL, fd, null);
    } else if (comptime has_getpeereid) {
        var change = [_]std.c.Kevent{.{
            .ident = @intCast(fd),
            .filter = if (old_interest == .read) @as(i16, std.c.EVFILT.READ) else @as(i16, std.c.EVFILT.WRITE),
            .flags = std.c.EV.DELETE,
            .fflags = 0,
            .data = 0,
            .udata = 0,
        }};
        var empty: [1]std.c.Kevent = undefined;
        _ = std.c.kevent(mux_fd, &change, 1, &empty, 0, null);
    }
}

fn unixMuxDrain(mux_fd: posix.fd_t) void {
    if (comptime is_windows) unreachable;
    if (mux_fd < 0) return;
    if (comptime is_linux) {
        var events: [MAX_UNIX_CLIENTS + 2]std.os.linux.epoll_event = undefined;
        _ = std.os.linux.epoll_wait(mux_fd, &events, @intCast(events.len), 0);
    } else if (comptime has_getpeereid) {
        var empty_changes: [1]std.c.Kevent = undefined;
        var events: [MAX_UNIX_CLIENTS + 2]std.c.Kevent = undefined;
        const zero_ts = std.c.timespec{ .sec = 0, .nsec = 0 };
        _ = std.c.kevent(mux_fd, &empty_changes, 0, &events, @intCast(events.len), &zero_ts);
    }
}

fn nowMonotonicNs() i128 {
    return @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
}

fn readSocket(fd: posix.socket_t, out: []u8) !usize {
    const n = std.c.read(fd, out.ptr, out.len);
    return switch (std.posix.errno(n)) {
        .SUCCESS => @intCast(n),
        else => |err| std.posix.unexpectedErrno(err),
    };
}

// ─── Windows-only imports ───
const win = if (is_windows) struct {
    const windows = std.os.windows;
    const kernel32 = windows.kernel32;
    const HANDLE = windows.HANDLE;
    const BOOL = windows.BOOL;
    const DWORD = windows.DWORD;
    const LPCWSTR = [*:0]const u16;

    extern "kernel32" fn CreateNamedPipeW(lpName: LPCWSTR, dwOpenMode: DWORD, dwPipeMode: DWORD, nMaxInstances: DWORD, nOutBufferSize: DWORD, nInBufferSize: DWORD, nDefaultTimeOut: DWORD, lpSecurityAttributes: ?*anyopaque) callconv(.winapi) HANDLE;
    extern "kernel32" fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn DisconnectNamedPipe(hNamedPipe: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn CloseHandle(hObject: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn GetLastError() callconv(.winapi) windows.Win32Error;
    extern "kernel32" fn ReadFile(hFile: HANDLE, lpBuffer: ?*anyopaque, nNumberOfBytesToRead: DWORD, lpNumberOfBytesRead: ?*DWORD, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn PeekNamedPipe(hNamedPipe: HANDLE, lpBuffer: ?*anyopaque, nBufferSize: DWORD, lpBytesRead: ?*DWORD, lpTotalBytesAvail: ?*DWORD, lpBytesLeftThisMessage: ?*DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn WriteFile(hFile: HANDLE, lpBuffer: ?*const anyopaque, nNumberOfBytesToWrite: DWORD, lpNumberOfBytesWritten: ?*DWORD, lpOverlapped: ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn FlushFileBuffers(hFile: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn CreateFileW(lpFileName: LPCWSTR, dwDesiredAccess: DWORD, dwShareMode: DWORD, lpSecurityAttributes: ?*anyopaque, dwCreationDisposition: DWORD, dwFlagsAndAttributes: DWORD, hTemplateFile: ?HANDLE) callconv(.winapi) HANDLE;
    extern "kernel32" fn WaitNamedPipeW(lpNamedPipeName: LPCWSTR, nTimeOut: DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn CancelSynchronousIo(hThread: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn GetNamedPipeServerProcessId(Pipe: HANDLE, ServerProcessId: *DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn GetNamedPipeClientProcessId(Pipe: HANDLE, ClientProcessId: *DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn GetCurrentProcess() callconv(.winapi) HANDLE;
    extern "kernel32" fn GetCurrentThread() callconv(.winapi) HANDLE;
    extern "kernel32" fn LocalFree(hMem: ?*anyopaque) callconv(.winapi) ?*anyopaque;
    extern "advapi32" fn OpenProcessToken(ProcessHandle: HANDLE, DesiredAccess: DWORD, TokenHandle: *HANDLE) callconv(.winapi) BOOL;
    extern "advapi32" fn OpenThreadToken(ThreadHandle: HANDLE, DesiredAccess: DWORD, OpenAsSelf: BOOL, TokenHandle: *HANDLE) callconv(.winapi) BOOL;
    extern "advapi32" fn ImpersonateNamedPipeClient(hNamedPipe: HANDLE) callconv(.winapi) BOOL;
    extern "advapi32" fn RevertToSelf() callconv(.winapi) BOOL;
    extern "advapi32" fn GetTokenInformation(TokenHandle: HANDLE, TokenInformationClass: c_int, TokenInformation: ?*anyopaque, TokenInformationLength: DWORD, ReturnLength: *DWORD) callconv(.winapi) BOOL;
    extern "advapi32" fn EqualSid(pSid1: *anyopaque, pSid2: *anyopaque) callconv(.winapi) BOOL;
    extern "advapi32" fn IsWellKnownSid(pSid: *anyopaque, WellKnownSidType: c_int) callconv(.winapi) BOOL;
    extern "advapi32" fn CreateWellKnownSid(WellKnownSidType: c_int, DomainSid: ?*anyopaque, pSid: ?*anyopaque, cbSid: *DWORD) callconv(.winapi) BOOL;
    extern "advapi32" fn DuplicateToken(ExistingTokenHandle: HANDLE, ImpersonationLevel: c_int, DuplicateTokenHandle: *HANDLE) callconv(.winapi) BOOL;
    extern "advapi32" fn CheckTokenMembership(TokenHandle: ?HANDLE, SidToCheck: *anyopaque, IsMember: *BOOL) callconv(.winapi) BOOL;
    extern "advapi32" fn ConvertSidToStringSidW(Sid: *anyopaque, StringSid: *?[*]u16) callconv(.winapi) BOOL;
    extern "advapi32" fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: LPCWSTR,
        StringSDRevision: DWORD,
        SecurityDescriptor: *?*anyopaque,
        SecurityDescriptorSize: ?*DWORD,
    ) callconv(.winapi) BOOL;
    extern "advapi32" fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        SecurityDescriptor: *anyopaque,
        RequestedStringSDRevision: DWORD,
        SecurityInformation: DWORD,
        StringSecurityDescriptor: *?[*]u16,
        StringSecurityDescriptorLen: ?*DWORD,
    ) callconv(.winapi) BOOL;
    extern "advapi32" fn GetKernelObjectSecurity(
        Handle: HANDLE,
        RequestedInformation: DWORD,
        pSecurityDescriptor: ?*anyopaque,
        nLength: DWORD,
        lpnLengthNeeded: *DWORD,
    ) callconv(.winapi) BOOL;

    const SECURITY_ATTRIBUTES = extern struct {
        nLength: DWORD,
        lpSecurityDescriptor: ?*anyopaque,
        bInheritHandle: BOOL,
    };

    const FALSE: BOOL = @fromBackingInt(@intCast(0));
    const TRUE: BOOL = @fromBackingInt(@intCast(1));
    const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
    const TOKEN_QUERY: DWORD = 0x0008;
    const TOKEN_DUPLICATE: DWORD = 0x0002;
    const TokenUser: c_int = 1;
    const SecurityIdentification: c_int = 1;
    const WinLocalSystemSid: c_int = 22;
    const WinBuiltinAdministratorsSid: c_int = 26;
    const SECURITY_MAX_SID_SIZE: usize = 68;
    const SDDL_REVISION_1: DWORD = 1;
    const DACL_SECURITY_INFORMATION: DWORD = 0x00000004;
    const PIPE_REJECT_REMOTE_CLIENTS: DWORD = 0x00000008;
    const PIPE_BUFFER_SIZE: DWORD = 65536;
    const ERROR_ACCESS_DENIED: windows.Win32Error = @fromBackingInt(@intCast(5));
    /// CreateFileW flags: ask for identification-level impersonation only, so a
    /// rogue pipe server cannot impersonate the connecting (administrator) client.
    const SECURITY_SQOS_PRESENT: DWORD = 0x00100000;
    const SECURITY_IDENTIFICATION: DWORD = 0x00010000;
} else struct {};

pub const DEFAULT_SOCKET_PATH = if (is_windows) "\\\\.\\pipe\\meshguard" else "/run/meshguard/meshguard.sock";
pub const FALLBACK_SOCKET_PATH_SUFFIX = "meshguard/meshguard.sock";
pub const CONTROL_PATH_ENV = "MESHGUARD_CONTROL_PATH";

pub const MAX_QUEUED_MESSAGES: usize = 64;
pub const MAX_MESSAGE_PAYLOAD: usize = 1024;
// A byte can expand to six JSON characters (\u00XX), plus sender and metadata.
pub const MAX_MESSAGE_RESPONSE: usize = MAX_MESSAGE_PAYLOAD * 6 + 256;
pub const MAX_APP_CHANNELS: usize = 8;
pub const MAX_APP_QUEUED_MESSAGES: usize = MAX_QUEUED_MESSAGES;
/// Decoded bytes carried by one XFERPUT or XFERGET command.
pub const MAX_TRANSFER_IO: usize = 48 * 1024;
/// Command and response lines, sized for base64 transfer payloads.
pub const MAX_COMMAND_LINE: usize = MAX_TRANSFER_IO * 4 / 3 + 1024;
pub const MAX_RESPONSE_LINE: usize = MAX_TRANSFER_IO * 4 / 3 + 1024;

// Bounded non-blocking Unix client table parameters (P0-8).
const MAX_UNIX_CLIENTS: usize = 32;
const MAX_UNIX_ACCEPTS_PER_TICK: usize = 16;
const MAX_UNIX_NON_OWNER_PER_UID: usize = 4;
const MAX_UNIX_NON_OWNER_TOTAL: usize = 16;
const NON_OWNER_MAX_LINE: usize = 256;
const OWNER_INITIAL_READ_CAP: usize = 512;
const MAX_UNIX_IO_STEPS_PER_CLIENT: usize = 8;
const UNIX_CLIENT_READ_TIMEOUT_NS: i128 = 1000 * std.time.ns_per_ms;
const UNIX_CLIENT_WRITE_TIMEOUT_NS: i128 = 1000 * std.time.ns_per_ms;

const UnixClientState = enum {
    empty,
    reading,
    writing,
};

const UnixClient = if (!is_windows) struct {
    fd: posix.socket_t = -1,
    state: UnixClientState = .empty,
    uid: std.c.uid_t = 0,
    owner_authorized: bool = false,
    deadline_ns: i128 = 0,
    mux_interest: UnixMuxInterest = .none,
    read_buf: ?[]u8 = null,
    read_len: usize = 0,
    write_buf: ?[]u8 = null,
    write_len: usize = 0,
    write_pos: usize = 0,
} else struct {};

const RelayStatusSnapshot = struct {
    active: bool = false,
    forwarding: [32]u8 = undefined,
    forwarding_len: usize = 0,
    clients: usize = 0,
    proven: usize = 0,
    claims: usize = 0,
    forwarded: u64 = 0,
    proofs: u64 = 0,
    handshakes_refused: u64 = 0,
    dropped_unproven_sender: u64 = 0,
    dropped_spoofed_sender: u64 = 0,
    dropped_not_admitted: u64 = 0,
    dropped_rate_limited: u64 = 0,
    dropped_unknown_destination: u64 = 0,
    dropped_overloaded: u64 = 0,

    fn fromCore(core: *const RelayCore.RelayCore, forwarding: []const u8) RelayStatusSnapshot {
        const s = core.stats;
        var snap = RelayStatusSnapshot{
            .active = true,
            .clients = core.connCount(),
            .proven = core.provenCount(),
            .claims = core.claimCount(),
            .forwarded = s.forwarded,
            .proofs = s.proofs,
            .handshakes_refused = s.handshakes_refused,
            .dropped_unproven_sender = s.droppedFor(.unproven_sender),
            .dropped_spoofed_sender = s.droppedFor(.spoofed_sender),
            .dropped_not_admitted = s.droppedFor(.not_admitted),
            .dropped_rate_limited = s.droppedFor(.rate_limited),
            .dropped_unknown_destination = s.droppedFor(.unknown_destination),
            .dropped_overloaded = s.droppedFor(.overloaded),
        };
        const n = @min(forwarding.len, snap.forwarding.len);
        @memcpy(snap.forwarding[0..n], forwarding[0..n]);
        snap.forwarding_len = n;
        return snap;
    }

    fn format(self: *const RelayStatusSnapshot, buf: []u8) []const u8 {
        if (!self.active) return "";
        return std.fmt.bufPrint(buf, ",\"relay\":{{\"forwarding\":\"{s}\",\"clients\":{d},\"proven\":{d},\"claims\":{d},\"forwarded\":{d},\"proofs\":{d},\"handshakes_refused\":{d},\"dropped\":{{\"unproven_sender\":{d},\"spoofed_sender\":{d},\"not_admitted\":{d},\"rate_limited\":{d},\"unknown_destination\":{d},\"overloaded\":{d}}}}}", .{
            self.forwarding[0..self.forwarding_len],
            self.clients,
            self.proven,
            self.claims,
            self.forwarded,
            self.proofs,
            self.handshakes_refused,
            self.dropped_unproven_sender,
            self.dropped_spoofed_sender,
            self.dropped_not_admitted,
            self.dropped_rate_limited,
            self.dropped_unknown_destination,
            self.dropped_overloaded,
        }) catch "";
    }
};

pub const QueuedMessage = struct {
    sender_pubkey: [32]u8,
    data: [MAX_MESSAGE_PAYLOAD]u8,
    len: usize,
    timestamp: i64,
};

const AppChannelQueue = struct {
    name: [app_channel.MAX_CHANNEL_LEN]u8 = undefined,
    name_len: usize = 0,
    queue: [MAX_APP_QUEUED_MESSAGES]QueuedMessage = undefined,
    queue_head: usize = 0,
    queue_tail: usize = 0,
    queue_count: usize = 0,
    in_use: bool = false,

    fn nameSlice(self: *const AppChannelQueue) []const u8 {
        return self.name[0..self.name_len];
    }
};

pub const SendDatagramFn = *const fn (ctx: *anyopaque, data: []const u8, ep: messages.Endpoint) bool;
pub const TickFn = *const fn (ctx: *anyopaque) void;

pub fn appendJsonEscaped(buf: []u8, pos: *usize, str: []const u8) bool {
    for (str) |c| {
        switch (c) {
            '"' => {
                if (pos.* + 2 > buf.len) return false;
                buf[pos.*] = '\\';
                buf[pos.* + 1] = '"';
                pos.* += 2;
            },
            '\\' => {
                if (pos.* + 2 > buf.len) return false;
                buf[pos.*] = '\\';
                buf[pos.* + 1] = '\\';
                pos.* += 2;
            },
            '\n' => {
                if (pos.* + 2 > buf.len) return false;
                buf[pos.*] = '\\';
                buf[pos.* + 1] = 'n';
                pos.* += 2;
            },
            '\r' => {
                if (pos.* + 2 > buf.len) return false;
                buf[pos.*] = '\\';
                buf[pos.* + 1] = 'r';
                pos.* += 2;
            },
            '\t' => {
                if (pos.* + 2 > buf.len) return false;
                buf[pos.*] = '\\';
                buf[pos.* + 1] = 't';
                pos.* += 2;
            },
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                if (pos.* + 6 > buf.len) return false;
                _ = std.fmt.bufPrint(buf[pos.*..], "\\u{x:0>4}", .{c}) catch return false;
                pos.* += 6;
            },
            else => {
                if (pos.* >= buf.len) return false;
                buf[pos.*] = c;
                pos.* += 1;
            },
        }
    }
    return true;
}

fn decodeBase64Exact(comptime N: usize, decoder: std.base64.Base64Decoder, src: []const u8) ?[N]u8 {
    const decoded_len = decoder.calcSizeForSlice(src) catch return null;
    if (decoded_len != N) return null;
    var out: [N]u8 = undefined;
    decoder.decode(&out, src) catch return null;
    return out;
}

pub fn parsePubkey(input: []const u8) ?[32]u8 {
    const trimmed = std.mem.trim(u8, input, " \t\r\n");
    if (trimmed.len == 64) {
        var out: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, trimmed) catch return null;
        return out;
    }
    if (trimmed.len == 43 or trimmed.len == 44) {
        if (decodeBase64Exact(32, std.base64.standard.Decoder, trimmed)) |out| return out;
        if (decodeBase64Exact(32, std.base64.url_safe_no_pad.Decoder, trimmed)) |out| return out;
        if (decodeBase64Exact(32, std.base64.url_safe.Decoder, trimmed)) |out| return out;
    }
    return null;
}

pub fn findJsonStringField(json: []const u8, field: []const u8) ?[]const u8 {
    var in_string = false;
    var escape = false;
    var depth: usize = 0;
    var i: usize = 0;

    while (i < json.len) : (i += 1) {
        const c = json[i];
        if (escape) {
            escape = false;
            continue;
        }
        if (c == '\\' and in_string) {
            escape = true;
            continue;
        }
        if (c == '"') {
            in_string = !in_string;
            if (in_string and depth == 1) {
                const key_start = i + 1;
                var j = key_start;
                var key_escape = false;
                while (j < json.len) : (j += 1) {
                    if (key_escape) {
                        key_escape = false;
                        continue;
                    }
                    if (json[j] == '\\') {
                        key_escape = true;
                        continue;
                    }
                    if (json[j] == '"') break;
                }
                if (j < json.len) {
                    const key = json[key_start..j];
                    i = j;
                    in_string = false;

                    var k = j + 1;
                    while (k < json.len and (json[k] == ' ' or json[k] == '\t' or json[k] == '\r' or json[k] == '\n')) : (k += 1) {}
                    if (k < json.len and json[k] == ':') {
                        k += 1;
                        while (k < json.len and (json[k] == ' ' or json[k] == '\t' or json[k] == '\r' or json[k] == '\n')) : (k += 1) {}
                        if (std.mem.eql(u8, key, field)) {
                            if (k < json.len and json[k] == '"') {
                                const val_start = k + 1;
                                var v = val_start;
                                var val_esc = false;
                                while (v < json.len) : (v += 1) {
                                    if (val_esc) {
                                        val_esc = false;
                                        continue;
                                    }
                                    if (json[v] == '\\') {
                                        val_esc = true;
                                        continue;
                                    }
                                    if (json[v] == '"') return json[val_start..v];
                                }
                                return null;
                            } else {
                                const val_start = k;
                                var v = val_start;
                                while (v < json.len) : (v += 1) {
                                    const vc = json[v];
                                    if (vc == ',' or vc == '}' or vc == ']' or vc == ' ' or vc == '\t' or vc == '\r' or vc == '\n') break;
                                }
                                if (v > val_start) return json[val_start..v];
                                return null;
                            }
                        }
                    }
                }
            }
            continue;
        }
        if (!in_string) {
            if (c == '{' or c == '[') {
                depth += 1;
            } else if (c == '}' or c == ']') {
                if (depth > 0) depth -= 1;
            }
        }
    }
    return null;
}

pub fn unescapeJsonString(input: []const u8, out: []u8) usize {
    var in_idx: usize = 0;
    var out_idx: usize = 0;
    while (in_idx < input.len and out_idx < out.len) {
        if (input[in_idx] == '\\' and in_idx + 1 < input.len) {
            in_idx += 1;
            switch (input[in_idx]) {
                'n' => out[out_idx] = '\n',
                'r' => out[out_idx] = '\r',
                't' => out[out_idx] = '\t',
                '"' => out[out_idx] = '"',
                '\\' => out[out_idx] = '\\',
                else => out[out_idx] = input[in_idx],
            }
            in_idx += 1;
            out_idx += 1;
        } else {
            out[out_idx] = input[in_idx];
            in_idx += 1;
            out_idx += 1;
        }
    }
    return out_idx;
}

const ResolvedPath = struct {
    path: []const u8,
    owned: bool,
};

pub fn validateControlPath(path: []const u8) !void {
    if (std.mem.trim(u8, path, " \t\r\n").len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidControlPath;
    if (comptime !is_windows) _ = try existingUnixSocket(path);
}

fn existingUnixSocket(path: []const u8) !?std.Io.File.Stat {
    const stat = std.Io.Dir.cwd().statFile(zio(), path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    if (stat.kind != .unix_domain_socket) return error.InvalidControlPath;
    return stat;
}

fn unlinkOwnedUnixSocket(path: []const u8, expected: std.Io.File.Stat) void {
    const current = (existingUnixSocket(path) catch return) orelse return;
    if (current.inode == expected.inode) deleteFileAbsolute(path);
}

fn removeStaleUnixSocket(path: []const u8) !void {
    const existing = (try existingUnixSocket(path)) orelse return;
    const addr = try initUnixSocketAddress(path);
    const probe = try linuxSocket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    defer closeSocket(probe);
    try setNonBlocking(probe);
    const rc = std.c.connect(probe, @ptrCast(&addr.addr), addr.len);
    switch (posix.errno(rc)) {
        .CONNREFUSED => unlinkOwnedUnixSocket(path, existing),
        .NOENT => {},
        else => return error.ControlSocketInUse,
    }
}

pub fn controlPathFromEnv(allocator: std.mem.Allocator) !?[]u8 {
    const path = try Config.getEnvVarOwned(allocator, CONTROL_PATH_ENV);
    if (path) |p| {
        errdefer allocator.free(p);
        try validateControlPath(p);
        return p;
    }
    return null;
}

fn resolveListenPath(allocator: std.mem.Allocator, custom_path: ?[]const u8) !ResolvedPath {
    if (custom_path) |p| {
        try validateControlPath(p);
        return .{ .path = p, .owned = false };
    }

    if (try controlPathFromEnv(allocator)) |env_path| {
        if (std.fs.path.dirname(env_path)) |dir| {
            if (dir.len > 0) {
                std.Io.Dir.cwd().createDirPath(zio(), dir) catch {};
            }
        }
        return .{ .path = env_path, .owned = true };
    }

    if (comptime is_windows) {
        return .{ .path = DEFAULT_SOCKET_PATH, .owned = false };
    }

    // Try /run/meshguard first (systemd convention), fall back to XDG config
    if (std.Io.Dir.cwd().createDirPath(zio(), "/run/meshguard")) |_| {
        return .{ .path = DEFAULT_SOCKET_PATH, .owned = false };
    } else |_| {
        const config_dir = Config.defaultConfigDir(allocator) catch
            return .{ .path = DEFAULT_SOCKET_PATH, .owned = false };
        defer allocator.free(config_dir);
        const sock_path = std.fs.path.join(allocator, &.{ config_dir, "meshguard.sock" }) catch
            return .{ .path = DEFAULT_SOCKET_PATH, .owned = false };
        std.Io.Dir.cwd().createDirPath(zio(), config_dir) catch {};
        return .{ .path = sock_path, .owned = true };
    }
}

pub const ControlSocket = struct {
    /// On Linux: Unix domain socket fd. On Windows: HANDLE to named pipe.
    server: if (is_windows) ?std.os.windows.HANDLE else ?posix.socket_t,
    socket_path: []const u8,
    socket_path_owned: bool,
    bound_socket_stat: ?std.Io.File.Stat = null,
    control_thread: ?std.Thread = null,
    windows_stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    windows_exited: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    windows_writing_reply: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    membership: *Membership.MembershipTable,
    our_pubkey: [32]u8,
    our_mesh_ip: [4]u8,
    stop_flag: ?*std.atomic.Value(bool) = null,
    our_wg_private: [32]u8,
    /// Relay forwarding counters for STATUS. On Windows, `pollWindows()` snapshots
    /// `relay_core` onto the main thread under `win_state_lock` so the pipe worker
    /// never races main-thread `RelayCore` mutations (P0-7).
    relay_core: ?*const RelayCore.RelayCore = null,
    relay_forwarding: []const u8 = "none",
    /// Set by RELOAD; the event loop re-reads trust lists.
    reload_flag: ?*std.atomic.Value(bool) = null,

    // Synchronized snapshot of main-thread-owned fields for the Windows pipe thread.
    win_state_lock: std.Io.Mutex = .init,
    win_relay_snapshot: RelayStatusSnapshot = .{},
    win_reload_flag: ?*std.atomic.Value(bool) = null,
    win_stop_flag: ?*std.atomic.Value(bool) = null,
    win_send_fn: ?SendDatagramFn = null,
    win_send_ctx: ?*anyopaque = null,
    win_polled_once: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    // Bounded non-blocking Unix client table + OS readiness multiplexer (P0-8).
    unix_mux_fd: if (is_windows) i32 else posix.fd_t = -1,
    unix_clients: if (is_windows) [0]UnixClient else [MAX_UNIX_CLIENTS]UnixClient = if (is_windows) .{} else @splat(.{}),
    unix_active_clients: usize = 0,

    // In-memory incoming legacy message queue (unframed / non-MGAPP1 plaintext)
    queue: [MAX_QUEUED_MESSAGES]QueuedMessage = undefined,
    queue_head: usize = 0,
    queue_tail: usize = 0,
    queue_count: usize = 0,
    queue_lock: std.Io.Mutex = .init,

    // Isolated per-channel application queues. Overflow drops the oldest
    // message on *that channel only* (same bound as MAX_QUEUED_MESSAGES).
    app_channels: [MAX_APP_CHANNELS]AppChannelQueue = @splat(.{}),

    // External hooks for datagram dispatch and event loop pump
    send_fn: ?SendDatagramFn = null,
    send_ctx: ?*anyopaque = null,
    tick_fn: ?TickFn = null,
    tick_ctx: ?*anyopaque = null,

    allocator: std.mem.Allocator,
    transfers: Transfers.TransferManager,
    /// Listener I/O buffers, allocated by listen() and freed by deinit().
    command_buf: ?[]u8 = null,
    response_buf: ?[]u8 = null,
    /// Throttle repeated empty `accept()` syscalls when `poll()` is called on
    /// every high-rate relay wakeup (R-2). Reset immediately when a client is handled.
    last_empty_poll_ns: i128 = 0,
    poll_skips: u8 = 0,
    /// Stays false until any transfer command or wire frame is observed, letting
    /// `transfersActive()` and `tickTransfers()` short-circuit without locking.
    transfers_touched: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn init(
        allocator: std.mem.Allocator,
        membership: *Membership.MembershipTable,
        our_pubkey: [32]u8,
        our_mesh_ip: [4]u8,
        our_wg_private: [32]u8,
        custom_path: ?[]const u8,
    ) !ControlSocket {
        const resolved = try resolveListenPath(allocator, custom_path);
        return .{
            .server = null,
            .socket_path = resolved.path,
            .socket_path_owned = resolved.owned,
            .membership = membership,
            .our_pubkey = our_pubkey,
            .our_mesh_ip = our_mesh_ip,
            .stop_flag = null,
            .our_wg_private = our_wg_private,
            .queue = undefined,
            .queue_head = 0,
            .queue_tail = 0,
            .queue_count = 0,
            .queue_lock = .init,
            .send_fn = null,
            .send_ctx = null,
            .tick_fn = null,
            .tick_ctx = null,
            .allocator = allocator,
            .transfers = Transfers.TransferManager.init(allocator, .{}),
        };
    }

    pub fn setStopFlag(self: *ControlSocket, stop_flag: *std.atomic.Value(bool)) void {
        self.stop_flag = stop_flag;
        self.win_state_lock.lockUncancelable(zio());
        defer self.win_state_lock.unlock(zio());
        self.win_stop_flag = stop_flag;
    }

    /// Demux incoming decrypted 0x50 plaintext.
    /// MGAPP1 frames go to the matching application channel (reject, no truncate).
    /// Unframed / non-MGAPP1 plaintext stays on the legacy queue (truncate as before).
    pub fn pushMessage(self: *ControlSocket, sender: [32]u8, data: []const u8) bool {
        if (transfer_wire.looksLikeTransferFrame(data)) {
            self.transfers_touched.store(true, .release);
            self.transfers.handleFrame(sender, data, nowMonotonicNs(), nowUnixSecs());
            return true;
        }
        if (app_channel.looksLikeAppFrame(data)) {
            const frame = app_channel.parse(data) catch return false;
            return self.pushAppMessage(sender, frame.channel, frame.payload);
        }
        return self.pushLegacyMessage(sender, data);
    }

    fn pushLegacyMessage(self: *ControlSocket, sender: [32]u8, data: []const u8) bool {
        self.queue_lock.lockUncancelable(zio());
        defer self.queue_lock.unlock(zio());

        if (self.queue_count >= MAX_QUEUED_MESSAGES) {
            // Drop oldest
            self.queue_head = (self.queue_head + 1) % MAX_QUEUED_MESSAGES;
            self.queue_count -= 1;
        }

        const slot = self.queue_tail;
        const copy_len = @min(data.len, MAX_MESSAGE_PAYLOAD);
        @memcpy(self.queue[slot].data[0..copy_len], data[0..copy_len]);
        self.queue[slot].sender_pubkey = sender;
        self.queue[slot].len = copy_len;
        self.queue[slot].timestamp = nowUnixSecs();

        self.queue_tail = (self.queue_tail + 1) % MAX_QUEUED_MESSAGES;
        self.queue_count += 1;
        return true;
    }

    fn enqueueLocked(q: []QueuedMessage, head: *usize, tail: *usize, count: *usize, cap: usize, sender: [32]u8, data: []const u8) void {
        if (count.* >= cap) {
            head.* = (head.* + 1) % cap;
            count.* -= 1;
        }
        const slot = tail.*;
        @memcpy(q[slot].data[0..data.len], data);
        q[slot].sender_pubkey = sender;
        q[slot].len = data.len;
        q[slot].timestamp = nowUnixSecs();
        tail.* = (tail.* + 1) % cap;
        count.* += 1;
    }

    fn findAppChannel(self: *ControlSocket, name: []const u8) ?*AppChannelQueue {
        for (&self.app_channels) |*ch| {
            if (ch.in_use and std.mem.eql(u8, ch.nameSlice(), name)) return ch;
        }
        return null;
    }

    fn findOrCreateAppChannel(self: *ControlSocket, name: []const u8) ?*AppChannelQueue {
        if (self.findAppChannel(name)) |ch| return ch;
        for (&self.app_channels) |*ch| {
            if (!ch.in_use) {
                @memcpy(ch.name[0..name.len], name);
                ch.name_len = name.len;
                ch.queue_head = 0;
                ch.queue_tail = 0;
                ch.queue_count = 0;
                ch.in_use = true;
                return ch;
            }
        }
        return null;
    }

    pub fn pushAppMessage(self: *ControlSocket, sender: [32]u8, channel: []const u8, data: []const u8) bool {
        if (!app_channel.isValidChannel(channel)) return false;
        if (data.len == 0 or data.len > app_channel.MAX_APP_PAYLOAD or !std.unicode.utf8ValidateSlice(data)) return false;

        self.queue_lock.lockUncancelable(zio());
        defer self.queue_lock.unlock(zio());

        const ch = self.findOrCreateAppChannel(channel) orelse return false;
        enqueueLocked(
            &ch.queue,
            &ch.queue_head,
            &ch.queue_tail,
            &ch.queue_count,
            MAX_APP_QUEUED_MESSAGES,
            sender,
            data,
        );
        return true;
    }

    pub fn popAppMessage(self: *ControlSocket, channel: []const u8) ?QueuedMessage {
        self.queue_lock.lockUncancelable(zio());
        defer self.queue_lock.unlock(zio());

        const ch = self.findAppChannel(channel) orelse return null;
        if (ch.queue_count == 0) return null;

        const msg = ch.queue[ch.queue_head];
        ch.queue_head = (ch.queue_head + 1) % MAX_APP_QUEUED_MESSAGES;
        ch.queue_count -= 1;
        // Reuse drained slots without evicting another channel's queued messages.
        if (ch.queue_count == 0) ch.in_use = false;
        return msg;
    }

    pub fn getAppMessageCount(self: *ControlSocket, channel: []const u8) usize {
        self.queue_lock.lockUncancelable(zio());
        defer self.queue_lock.unlock(zio());
        const ch = self.findAppChannel(channel) orelse return 0;
        return ch.queue_count;
    }

    pub fn popMessage(self: *ControlSocket) ?QueuedMessage {
        self.queue_lock.lockUncancelable(zio());
        defer self.queue_lock.unlock(zio());

        if (self.queue_count == 0) return null;

        const msg = self.queue[self.queue_head];
        self.queue_head = (self.queue_head + 1) % MAX_QUEUED_MESSAGES;
        self.queue_count -= 1;
        return msg;
    }

    pub fn getMessageCount(self: *ControlSocket) usize {
        self.queue_lock.lockUncancelable(zio());
        defer self.queue_lock.unlock(zio());
        return self.queue_count;
    }

    pub fn setSendHandler(self: *ControlSocket, ctx: *anyopaque, send_fn: SendDatagramFn) void {
        self.send_ctx = ctx;
        self.send_fn = send_fn;
        {
            self.win_state_lock.lockUncancelable(zio());
            defer self.win_state_lock.unlock(zio());
            self.win_send_ctx = ctx;
            self.win_send_fn = send_fn;
        }
        // `self` is at its final address once the daemon wires its sender.
        self.transfers.setSender(self, transferSend);
    }

    fn transferSend(ctx: *anyopaque, peer: [32]u8, plaintext: []const u8) bool {
        const self: *ControlSocket = @ptrCast(@alignCast(ctx));
        return self.seal(peer, plaintext) == null;
    }

    /// The listening descriptor for event loops that wait on several fds (-1 when none).
    pub fn listenerFd(self: *const ControlSocket) if (is_windows) i32 else posix.fd_t {
        if (comptime is_windows) return -1;
        return self.server orelse -1;
    }

    /// Descriptor for event loops multiplexing control socket readiness with UDP/TUN
    /// sockets and calling `pollNow()` only when readable (R-2 / P0-8).
    /// On Unix, returns the epoll/kqueue fd aggregating both the listening socket and
    /// any active non-blocking client sockets so split writes wake the loop promptly.
    pub fn getPollFd(self: *const ControlSocket) if (is_windows) i32 else posix.fd_t {
        if (comptime is_windows) return -1;
        if (self.unix_mux_fd >= 0) return self.unix_mux_fd;
        return self.listenerFd();
    }

    /// Whether transfers need frequent ticks for pacing and retransmission.
    pub fn transfersActive(self: *ControlSocket) bool {
        if (!self.transfers_touched.load(.acquire)) return false;
        return self.transfers.active();
    }

    /// Drive transfer retransmission and expiry. Call from every event loop iteration.
    /// Also reaps timed-out Unix control clients when any are active (P0-8).
    pub fn tickTransfers(self: *ControlSocket) void {
        if (comptime !is_windows) {
            if (self.unix_active_clients > 0) {
                _ = self.reapExpiredUnixClients(nowMonotonicNs());
            }
        }
        if (!self.transfers_touched.load(.acquire)) return;
        self.transfers.tick(nowMonotonicNs());
    }

    pub fn setTickHandler(self: *ControlSocket, ctx: *anyopaque, tick_fn: TickFn) void {
        self.tick_ctx = ctx;
        self.tick_fn = tick_fn;
    }

    pub fn listen(self: *ControlSocket) !void {
        if (self.command_buf == null) self.command_buf = try self.allocator.alloc(u8, MAX_COMMAND_LINE);
        if (self.response_buf == null) self.response_buf = try self.allocator.alloc(u8, MAX_RESPONSE_LINE);
        if (comptime is_windows) {
            try self.listenWindows();
        } else {
            try self.listenUnix();
        }
    }

    fn listenUnix(self: *ControlSocket) !void {
        if (comptime is_windows) unreachable;
        try removeStaleUnixSocket(self.socket_path);

        const addr = try initUnixSocketAddress(self.socket_path);
        const sock_type = if (comptime is_linux)
            posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC
        else
            posix.SOCK.STREAM;
        const sock = try linuxSocket(posix.AF.UNIX, sock_type, 0);
        errdefer closeSocket(sock);
        if (comptime !is_linux) {
            try setNonBlocking(sock);
            try setCloexec(sock);
        }

        // The socket is created world-writable (0666): STATUS and PEERS are public,
        // and every command that acts as this node checks peer credentials. The mode
        // is set through umask at bind time rather than chmod on the path afterwards,
        // which would follow a symlink planted in a writable control directory.
        const previous_umask = std.c.umask(0o111);
        const bind_result = std.c.bind(sock, @ptrCast(&addr.addr), addr.len);
        _ = std.c.umask(previous_umask);
        if (bind_result != 0) {
            return error.BindFailed;
        }
        const bound_stat = (try existingUnixSocket(self.socket_path)) orelse return error.BindFailed;
        errdefer unlinkOwnedUnixSocket(self.socket_path, bound_stat);
        if (std.c.listen(sock, 64) != 0) {
            return error.ListenFailed;
        }

        const mux_fd = unixMuxCreate();
        if (mux_fd >= 0) {
            if (unixMuxAdd(mux_fd, sock, .read)) {
                self.unix_mux_fd = mux_fd;
            } else {
                closeSocket(mux_fd);
                self.unix_mux_fd = -1;
            }
        } else {
            self.unix_mux_fd = -1;
        }

        self.server = sock;
        self.bound_socket_stat = bound_stat;
    }

    fn syncWindowsState(self: *ControlSocket) void {
        const snap = if (self.relay_core) |core|
            RelayStatusSnapshot.fromCore(core, self.relay_forwarding)
        else
            RelayStatusSnapshot{};
        self.win_state_lock.lockUncancelable(zio());
        defer self.win_state_lock.unlock(zio());
        self.win_relay_snapshot = snap;
        self.win_reload_flag = self.reload_flag;
        self.win_stop_flag = self.stop_flag;
        self.win_send_fn = self.send_fn;
        self.win_send_ctx = self.send_ctx;
    }

    fn listenWindows(self: *ControlSocket) !void {
        if (comptime !is_windows) return;
        var name_buf: [512]u16 = undefined;
        const pipe_name = try windowsPipeNameZ(self.socket_path, &name_buf);

        // SECURITY (P0-7): enforce an explicit protected DACL allowing ONLY
        // LocalSystem, elevated Builtin Administrators, and this daemon's user
        // SID, and reject remote SMB clients. Never fall back to a NULL DACL.
        const sd = try windowsPipeCreateSecurityDescriptor();
        defer _ = win.LocalFree(sd);
        var sa = win.SECURITY_ATTRIBUTES{
            .nLength = @sizeOf(win.SECURITY_ATTRIBUTES),
            .lpSecurityDescriptor = sd,
            .bInheritHandle = win.FALSE,
        };

        // Reserve the name synchronously: duplicate daemons must not share it.
        const pipe_handle = win.CreateNamedPipeW(
            pipe_name,
            0x00000003 | 0x00080000, // PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
            win.PIPE_REJECT_REMOTE_CLIENTS, // PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
            1,
            win.PIPE_BUFFER_SIZE,
            win.PIPE_BUFFER_SIZE,
            5000,
            @ptrCast(&sa),
        );
        if (pipe_handle == win.windows.INVALID_HANDLE_VALUE) return error.BindFailed;
        errdefer _ = win.CloseHandle(pipe_handle);

        // Snapshot main-thread fields before spawning the worker thread.
        self.syncWindowsState();
        self.win_polled_once.store(false, .release);
        self.windows_stopping.store(false, .release);
        self.windows_exited.store(false, .release);
        self.windows_writing_reply.store(false, .release);
        self.control_thread = try std.Thread.spawn(.{}, controlThreadWindows, .{ self, pipe_handle });
        self.server = pipe_handle;
    }

    fn waitForInitialWindowsPoll(self: *ControlSocket, cmd: []const u8) void {
        if (self.win_polled_once.load(.acquire)) return;
        const trimmed = std.mem.trim(u8, cmd, " \t\r\n");
        const needs_sync = blk: {
            self.win_state_lock.lockUncancelable(zio());
            defer self.win_state_lock.unlock(zio());
            if (std.mem.eql(u8, trimmed, "STATUS")) break :blk !self.win_relay_snapshot.active;
            if (std.mem.eql(u8, trimmed, "RELOAD")) break :blk self.win_reload_flag == null;
            break :blk false;
        };
        if (!needs_sync) return;

        // `main.zig` wires `relay_core` and `reload_flag` immediately after `listen()`
        // and enters the event loop where `pollWindows()` publishes them safely.
        // Wait briefly for that first main-thread sync instead of returning a partial
        // STATUS/RELOAD response during the startup window.
        const deadline_ns = nowMonotonicNs() + 750 * std.time.ns_per_ms;
        while (!self.win_polled_once.load(.acquire) and !self.windows_stopping.load(.acquire)) {
            if (nowMonotonicNs() >= deadline_ns) break;
            std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(5 * std.time.ns_per_ms), .awake) catch {};
        }
    }

    fn controlThreadWindows(self: *ControlSocket, pipe_handle: win.HANDLE) void {
        defer self.windows_exited.store(true, .release);
        defer _ = win.DisconnectNamedPipe(pipe_handle);
        while (!self.windows_stopping.load(.acquire)) {
            const stop_flag = blk: {
                self.win_state_lock.lockUncancelable(zio());
                defer self.win_state_lock.unlock(zio());
                break :blk self.win_stop_flag;
            };
            if (stop_flag) |flag| {
                if (!flag.load(.acquire)) break;
            }

            const connected = win.ConnectNamedPipe(pipe_handle, null);
            if (connected == win.FALSE) {
                const err = win.GetLastError();
                if (err != @as(win.windows.Win32Error, @fromBackingInt(@intCast(535)))) { // ERROR_PIPE_CONNECTED
                    _ = win.DisconnectNamedPipe(pipe_handle);
                    continue;
                }
            }

            if (self.windows_stopping.load(.acquire)) {
                _ = win.DisconnectNamedPipe(pipe_handle);
                break;
            }

            const buf = self.command_buf.?;
            if (readWindowsLineWithStop(pipe_handle, buf, &self.windows_stopping)) |bytes_read| {
                // Defense-in-depth (P0-7): verify the connecting client's token SID
                // AFTER ReadFile succeeds so the ImpersonateNamedPipeClient fallback
                // (required when an elevated admin/SYSTEM client connects to a
                // non-elevated daemon) has a received message context to bind to.
                const owner = windowsPipeClientAuthorized(pipe_handle);
                const cmd = std.mem.trimEnd(u8, buf[0..bytes_read], "\r\n");
                self.waitForInitialWindowsPoll(cmd);
                const resp_buf = self.response_buf.?;
                // Mark reply-in-progress BEFORE executing the command: `STOP` clears
                // `stop_flag`, which lets the main thread enter `deinit()` immediately;
                // `deinit()` grants a brief grace window before CancelSynchronousIo so
                // the client always receives its reply cleanly.
                self.windows_writing_reply.store(true, .release);
                defer self.windows_writing_reply.store(false, .release);
                const resp_len = self.formatCommandResponseInternal(cmd, resp_buf, owner, true);
                var written: usize = 0;
                while (written < resp_len) {
                    var bytes_written: win.DWORD = 0;
                    if (win.WriteFile(pipe_handle, @ptrCast(resp_buf[written..resp_len].ptr), @intCast(resp_len - written), &bytes_written, null) == win.FALSE or bytes_written == 0) break;
                    written += bytes_written;
                }
                if (resp_len > 0) _ = win.FlushFileBuffers(pipe_handle);
            } else |_| {}

            _ = win.DisconnectNamedPipe(pipe_handle);
        }
    }

    const EMPTY_POLL_THROTTLE_NS: i128 = 5 * std.time.ns_per_ms;
    const EMPTY_POLL_MAX_SKIPS: u8 = 32;

    pub fn poll(self: *ControlSocket) bool {
        if (comptime is_windows) {
            return self.pollWindows();
        } else {
            return self.pollUnix();
        }
    }

    /// Drain pending control connections immediately without empty-poll throttling.
    /// Intended for event loops whose `poll()` already observed readability on `getPollFd()`.
    pub fn pollNow(self: *ControlSocket) bool {
        if (comptime is_windows) {
            return self.pollWindows();
        } else {
            const sock = self.server orelse return false;
            return self.pollUnixNow(sock);
        }
    }

    fn pollUnix(self: *ControlSocket) bool {
        if (comptime is_windows) unreachable;
        const sock = self.server orelse return false;
        if (self.unix_active_clients == 0 and self.last_empty_poll_ns != 0) {
            const now = nowMonotonicNs();
            if (now - self.last_empty_poll_ns < EMPTY_POLL_THROTTLE_NS and self.poll_skips < EMPTY_POLL_MAX_SKIPS) {
                self.poll_skips += 1;
                return false;
            }
        }
        return self.pollUnixNow(sock);
    }

    fn pollUnixNow(self: *ControlSocket, sock: posix.socket_t) bool {
        if (comptime is_windows) unreachable;
        const now_ns = nowMonotonicNs();
        var handled = false;

        // 1. Advance existing non-blocking clients and reap expired ones first,
        // freeing capacity for waiting connections on the same tick (P0-8).
        if (self.unix_active_clients > 0) {
            if (self.advanceUnixClients(now_ns)) handled = true;
        }

        // 2. Accept a bounded batch of new non-blocking clients per tick.
        if (self.acceptNewUnixClients(sock, now_ns)) handled = true;

        // 3. Clear level-triggered mux ready list after draining sockets so
        // `poll(getPollFd())` / `io_uring` will not busy-spin on idle clients.
        unixMuxDrain(self.unix_mux_fd);

        self.poll_skips = 0;
        self.last_empty_poll_ns = if (handled or self.unix_active_clients > 0) 0 else now_ns;
        return handled;
    }

    fn pollWindows(self: *ControlSocket) bool {
        self.syncWindowsState();
        self.win_polled_once.store(true, .release);
        return false;
    }

    fn closeUnixClient(self: *ControlSocket, slot: *UnixClient) void {
        if (comptime is_windows) unreachable;
        if (slot.state == .empty) return;
        if (slot.mux_interest != .none) {
            unixMuxRemove(self.unix_mux_fd, slot.fd, slot.mux_interest);
            slot.mux_interest = .none;
        }
        if (slot.fd >= 0) {
            closeSocket(slot.fd);
            slot.fd = -1;
        }
        if (slot.read_buf) |b| {
            self.allocator.free(b);
            slot.read_buf = null;
        }
        if (slot.write_buf) |b| {
            self.allocator.free(b);
            slot.write_buf = null;
        }
        slot.read_len = 0;
        slot.write_len = 0;
        slot.write_pos = 0;
        slot.state = .empty;
        if (self.unix_active_clients > 0) self.unix_active_clients -= 1;
    }

    fn reapExpiredUnixClients(self: *ControlSocket, now_ns: i128) bool {
        if (comptime is_windows) unreachable;
        var reaped = false;
        for (&self.unix_clients) |*slot| {
            if (slot.state != .empty and now_ns >= slot.deadline_ns) {
                self.closeUnixClient(slot);
                reaped = true;
            }
        }
        return reaped;
    }

    fn selectUnixClientSlot(clients: []const UnixClient, uid: std.c.uid_t, owner_authorized: bool) ?usize {
        if (comptime is_windows) unreachable;
        var free_slot: ?usize = null;
        var non_owner_total: usize = 0;
        var uid_active: usize = 0;
        for (clients, 0..) |c, i| {
            if (c.state == .empty) {
                if (free_slot == null) free_slot = i;
                continue;
            }
            if (!c.owner_authorized) {
                non_owner_total += 1;
                if (c.uid == uid) uid_active += 1;
            }
        }
        if (!owner_authorized) {
            if (non_owner_total >= MAX_UNIX_NON_OWNER_TOTAL) return null;
            if (uid_active >= MAX_UNIX_NON_OWNER_PER_UID) return null;
        }
        return free_slot;
    }

    fn unixMaxLineForClient(owner_authorized: bool) usize {
        return if (owner_authorized) MAX_COMMAND_LINE else NON_OWNER_MAX_LINE;
    }

    fn acceptNewUnixClients(self: *ControlSocket, sock: posix.socket_t, now_ns: i128) bool {
        if (comptime is_windows) unreachable;
        const cmd_scratch = self.command_buf.?;
        const resp_scratch = self.response_buf.?;
        var handled = false;
        var accepted: usize = 0;

        while (accepted < MAX_UNIX_ACCEPTS_PER_TICK) : (accepted += 1) {
            const client_fd = acceptClientUnix(sock) orelse break;
            handled = true;

            const peer = peerCredUnix(client_fd) orelse UnixPeerInfo{
                .uid = std.math.maxInt(std.c.uid_t),
                .owner_authorized = false,
            };
            const slot_idx = selectUnixClientSlot(&self.unix_clients, peer.uid, peer.owner_authorized) orelse {
                closeSocket(client_fd);
                continue;
            };

            const max_line = unixMaxLineForClient(peer.owner_authorized);

            // Fast path: most local CLI requests arrive in one datagram-sized write.
            // Try non-blocking read -> execute -> non-blocking write without allocating
            // a slot buffer or touching epoll/kqueue.
            switch (readSocketNonBlocking(client_fd, cmd_scratch[0..max_line])) {
                .eof, .failed => {
                    closeSocket(client_fd);
                    continue;
                },
                .would_block => {
                    // Client connected but sent 0 bytes yet: park in slot with 0 heap bytes.
                    const slot = &self.unix_clients[slot_idx];
                    slot.* = .{
                        .fd = client_fd,
                        .state = .reading,
                        .uid = peer.uid,
                        .owner_authorized = peer.owner_authorized,
                        .deadline_ns = now_ns + UNIX_CLIENT_READ_TIMEOUT_NS,
                        .mux_interest = .none,
                    };
                    if (unixMuxAdd(self.unix_mux_fd, client_fd, .read)) {
                        slot.mux_interest = .read;
                    }
                    self.unix_active_clients += 1;
                },
                .bytes => |n| {
                    if (std.mem.indexOfScalar(u8, cmd_scratch[0..n], '\n')) |nl| {
                        const cmd = std.mem.trimEnd(u8, cmd_scratch[0 .. nl + 1], "\r\n");
                        const resp_len = self.formatCommandResponseInternal(cmd, resp_scratch, peer.owner_authorized, false);
                        if (resp_len == 0) {
                            closeSocket(client_fd);
                            continue;
                        }
                        var sent: usize = 0;
                        var write_failed = false;
                        var steps: usize = 0;
                        while (sent < resp_len and steps < MAX_UNIX_IO_STEPS_PER_CLIENT) : (steps += 1) {
                            switch (sendSocketNonBlocking(client_fd, resp_scratch[sent..resp_len])) {
                                .bytes => |wn| sent += wn,
                                .would_block => break,
                                .eof, .failed => {
                                    write_failed = true;
                                    break;
                                },
                            }
                        }
                        if (write_failed or sent >= resp_len) {
                            closeSocket(client_fd);
                            continue;
                        }
                        const rem = resp_len - sent;
                        const wbuf = self.allocator.alloc(u8, rem) catch {
                            closeSocket(client_fd);
                            continue;
                        };
                        @memcpy(wbuf, resp_scratch[sent..resp_len]);
                        const slot = &self.unix_clients[slot_idx];
                        slot.* = .{
                            .fd = client_fd,
                            .state = .writing,
                            .uid = peer.uid,
                            .owner_authorized = peer.owner_authorized,
                            .deadline_ns = now_ns + UNIX_CLIENT_WRITE_TIMEOUT_NS,
                            .mux_interest = .none,
                            .write_buf = wbuf,
                            .write_len = rem,
                            .write_pos = 0,
                        };
                        if (unixMuxAdd(self.unix_mux_fd, client_fd, .write)) {
                            slot.mux_interest = .write;
                        }
                        self.unix_active_clients += 1;
                    } else {
                        // Partial command line without '\n'.
                        if (n >= max_line) {
                            closeSocket(client_fd);
                            continue;
                        }
                        const init_cap = if (!peer.owner_authorized)
                            NON_OWNER_MAX_LINE
                        else
                            @min(max_line, @max(OWNER_INITIAL_READ_CAP, n * 2));
                        const rbuf = self.allocator.alloc(u8, init_cap) catch {
                            closeSocket(client_fd);
                            continue;
                        };
                        @memcpy(rbuf[0..n], cmd_scratch[0..n]);
                        const slot = &self.unix_clients[slot_idx];
                        slot.* = .{
                            .fd = client_fd,
                            .state = .reading,
                            .uid = peer.uid,
                            .owner_authorized = peer.owner_authorized,
                            .deadline_ns = now_ns + UNIX_CLIENT_READ_TIMEOUT_NS,
                            .mux_interest = .none,
                            .read_buf = rbuf,
                            .read_len = n,
                        };
                        if (unixMuxAdd(self.unix_mux_fd, client_fd, .read)) {
                            slot.mux_interest = .read;
                        }
                        self.unix_active_clients += 1;
                    }
                },
            }
        }
        return handled;
    }

    fn appendUnixClientRead(self: *ControlSocket, slot: *UnixClient, chunk: []const u8, max_line: usize) bool {
        if (comptime is_windows) unreachable;
        const needed = slot.read_len + chunk.len;
        if (needed > max_line) return false;

        if (slot.read_buf) |existing| {
            if (needed <= existing.len) {
                @memcpy(existing[slot.read_len..needed], chunk);
                slot.read_len = needed;
                return true;
            }
            const new_cap = @min(max_line, @max(existing.len * 2, needed));
            const grown = self.allocator.alloc(u8, new_cap) catch return false;
            @memcpy(grown[0..slot.read_len], existing[0..slot.read_len]);
            @memcpy(grown[slot.read_len..needed], chunk);
            self.allocator.free(existing);
            slot.read_buf = grown;
            slot.read_len = needed;
            return true;
        } else {
            const init_cap = if (!slot.owner_authorized)
                NON_OWNER_MAX_LINE
            else
                @min(max_line, @max(OWNER_INITIAL_READ_CAP, needed));
            const buf = self.allocator.alloc(u8, init_cap) catch return false;
            @memcpy(buf[0..chunk.len], chunk);
            slot.read_buf = buf;
            slot.read_len = chunk.len;
            return true;
        }
    }

    fn executeUnixSlotCommand(self: *ControlSocket, slot: *UnixClient, line_with_nl: []const u8, now_ns: i128) void {
        if (comptime is_windows) unreachable;
        const resp_scratch = self.response_buf.?;
        const cmd = std.mem.trimEnd(u8, line_with_nl, "\r\n");
        const resp_len = self.formatCommandResponseInternal(cmd, resp_scratch, slot.owner_authorized, false);
        if (slot.read_buf) |rb| {
            self.allocator.free(rb);
            slot.read_buf = null;
            slot.read_len = 0;
        }
        if (resp_len == 0) {
            self.closeUnixClient(slot);
            return;
        }

        var sent: usize = 0;
        var write_failed = false;
        var steps: usize = 0;
        while (sent < resp_len and steps < MAX_UNIX_IO_STEPS_PER_CLIENT) : (steps += 1) {
            switch (sendSocketNonBlocking(slot.fd, resp_scratch[sent..resp_len])) {
                .bytes => |wn| sent += wn,
                .would_block => break,
                .eof, .failed => {
                    write_failed = true;
                    break;
                },
            }
        }
        if (write_failed or sent >= resp_len) {
            self.closeUnixClient(slot);
            return;
        }

        const rem = resp_len - sent;
        const wbuf = self.allocator.alloc(u8, rem) catch {
            self.closeUnixClient(slot);
            return;
        };
        @memcpy(wbuf, resp_scratch[sent..resp_len]);
        slot.write_buf = wbuf;
        slot.write_len = rem;
        slot.write_pos = 0;
        slot.state = .writing;
        slot.deadline_ns = now_ns + UNIX_CLIENT_WRITE_TIMEOUT_NS;
        if (unixMuxUpdate(self.unix_mux_fd, slot.fd, slot.mux_interest, .write)) {
            slot.mux_interest = .write;
        }
    }

    fn advanceUnixClients(self: *ControlSocket, now_ns: i128) bool {
        if (comptime is_windows) unreachable;
        const cmd_scratch = self.command_buf.?;
        var handled = false;

        for (&self.unix_clients) |*slot| {
            if (slot.state == .empty) continue;

            if (now_ns >= slot.deadline_ns) {
                self.closeUnixClient(slot);
                handled = true;
                continue;
            }

            switch (slot.state) {
                .empty => unreachable,
                .reading => {
                    const max_line = unixMaxLineForClient(slot.owner_authorized);
                    var steps: usize = 0;
                    while (slot.state == .reading and steps < MAX_UNIX_IO_STEPS_PER_CLIENT) : (steps += 1) {
                        const avail = max_line - slot.read_len;
                        if (avail == 0) {
                            self.closeUnixClient(slot);
                            handled = true;
                            break;
                        }
                        switch (readSocketNonBlocking(slot.fd, cmd_scratch[0..avail])) {
                            .would_block => break,
                            .eof, .failed => {
                                self.closeUnixClient(slot);
                                handled = true;
                                break;
                            },
                            .bytes => |n| {
                                handled = true;
                                if (std.mem.indexOfScalar(u8, cmd_scratch[0..n], '\n')) |nl| {
                                    if (slot.read_len == 0) {
                                        self.executeUnixSlotCommand(slot, cmd_scratch[0 .. nl + 1], now_ns);
                                    } else {
                                        if (!self.appendUnixClientRead(slot, cmd_scratch[0 .. nl + 1], max_line)) {
                                            self.closeUnixClient(slot);
                                        } else {
                                            const full_line = slot.read_buf.?[0..slot.read_len];
                                            self.executeUnixSlotCommand(slot, full_line, now_ns);
                                        }
                                    }
                                    break;
                                }
                                if (slot.read_len + n >= max_line) {
                                    self.closeUnixClient(slot);
                                    break;
                                }
                                if (!self.appendUnixClientRead(slot, cmd_scratch[0..n], max_line)) {
                                    self.closeUnixClient(slot);
                                    break;
                                }
                            },
                        }
                    }
                },
                .writing => {
                    const wbuf = slot.write_buf orelse {
                        self.closeUnixClient(slot);
                        handled = true;
                        continue;
                    };
                    var steps: usize = 0;
                    while (slot.write_pos < slot.write_len and steps < MAX_UNIX_IO_STEPS_PER_CLIENT) : (steps += 1) {
                        switch (sendSocketNonBlocking(slot.fd, wbuf[slot.write_pos..slot.write_len])) {
                            .bytes => |wn| {
                                slot.write_pos += wn;
                                handled = true;
                            },
                            .would_block => break,
                            .eof, .failed => {
                                self.closeUnixClient(slot);
                                handled = true;
                                break;
                            },
                        }
                    }
                    if (slot.state == .writing and slot.write_pos >= slot.write_len) {
                        self.closeUnixClient(slot);
                    }
                },
            }
        }
        return handled;
    }

    pub fn formatCommandResponse(self: *ControlSocket, cmd_raw: []const u8, buf: []u8, owner_authorized: bool) usize {
        return self.formatCommandResponseInternal(cmd_raw, buf, owner_authorized, false);
    }

    fn formatCommandResponseInternal(self: *ControlSocket, cmd_raw: []const u8, buf: []u8, owner_authorized: bool, from_worker: bool) usize {
        const line = std.mem.trimStart(u8, std.mem.trimEnd(u8, cmd_raw, "\r\n"), " \t");
        // Everything after the APPSEND channel separator is application data.
        const cmd = if (std.mem.startsWith(u8, line, "APPSEND ")) line else std.mem.trimEnd(u8, line, " \t");

        if (std.mem.eql(u8, cmd, "PEERS")) {
            return self.formatPeers(buf);
        } else if (std.mem.eql(u8, cmd, "STATUS")) {
            return self.formatStatus(buf, from_worker);
        } else if (std.mem.eql(u8, cmd, "RELOAD")) {
            if (!owner_authorized) return formatError(buf, "unauthorized: reload requires the daemon owner");
            const flag = if (from_worker) blk: {
                self.win_state_lock.lockUncancelable(zio());
                defer self.win_state_lock.unlock(zio());
                break :blk self.win_reload_flag;
            } else self.reload_flag;
            const reload_flag = flag orelse return formatError(buf, "reload not supported");
            reload_flag.store(true, .release);
            const msg = "{\"ok\":true,\"reloading\":true}\n";
            @memcpy(buf[0..msg.len], msg);
            return msg.len;
        } else if (std.mem.eql(u8, cmd, "STOP")) {
            if (!owner_authorized) {
                const msg = "{\"ok\":false,\"error\":\"unauthorized\"}\n";
                @memcpy(buf[0..msg.len], msg);
                return msg.len;
            }
            const flag = if (from_worker) blk: {
                self.win_state_lock.lockUncancelable(zio());
                defer self.win_state_lock.unlock(zio());
                break :blk self.win_stop_flag;
            } else self.stop_flag;
            if (flag) |stop_flag| {
                stop_flag.store(false, .release);
                const msg = "{\"ok\":true,\"stopping\":true}\n";
                @memcpy(buf[0..msg.len], msg);
                return msg.len;
            }
            const msg = "{\"ok\":false,\"error\":\"stop not supported\"}\n";
            @memcpy(buf[0..msg.len], msg);
            return msg.len;
        } else if (std.mem.eql(u8, cmd, "MSGS")) {
            // Reading or sending messages is acting as this node's identity: owner only.
            if (!owner_authorized) return formatError(buf, "unauthorized: messaging requires the daemon owner");
            return self.formatMsgs(buf);
        } else if (std.mem.eql(u8, cmd, "RECV") or std.mem.startsWith(u8, cmd, "RECV ")) {
            if (!owner_authorized) return formatError(buf, "unauthorized: messaging requires the daemon owner");
            var timeout_ms: u32 = 0;
            if (cmd.len > 4) {
                const arg = std.mem.trim(u8, cmd[4..], " \t\r\n");
                timeout_ms = std.fmt.parseInt(u32, arg, 10) catch 0;
            }
            return self.handleRecv(timeout_ms, buf);
        } else if (std.mem.startsWith(u8, cmd, "SEND ")) {
            if (!owner_authorized) return formatError(buf, "unauthorized: messaging requires the daemon owner");
            return self.handleSend(cmd[5..], buf);
        } else if (std.mem.eql(u8, cmd, "APPINFO")) {
            return formatAppInfo(buf);
        } else if (std.mem.eql(u8, cmd, "APPRECV") or std.mem.startsWith(u8, cmd, "APPRECV ")) {
            if (!owner_authorized) return formatError(buf, "unauthorized: messaging requires the daemon owner");
            const channel = if (cmd.len > 7) std.mem.trim(u8, cmd[7..], " \t\r\n") else "";
            return self.handleAppRecv(channel, buf);
        } else if (std.mem.startsWith(u8, cmd, "APPSEND ")) {
            if (!owner_authorized) return formatError(buf, "unauthorized: messaging requires the daemon owner");
            return self.handleAppSend(cmd["APPSEND ".len..], buf);
        } else if (std.mem.startsWith(u8, cmd, "XFER")) {
            if (!owner_authorized) return formatError(buf, "unauthorized: transfers require the daemon owner");
            return self.handleTransferCommand(cmd, buf);
        } else {
            return formatError(buf, "unknown command");
        }
    }

    pub fn handleCommand(self: *ControlSocket, cmd_raw: []const u8, resp_buf: []u8) usize {
        return self.formatCommandResponse(cmd_raw, resp_buf, true);
    }

    fn formatError(buf: []u8, msg: []const u8) usize {
        var pos: usize = 0;
        const pre = "{\"error\":\"";
        if (pos + pre.len > buf.len) return 0;
        @memcpy(buf[pos..][0..pre.len], pre);
        pos += pre.len;

        if (!appendJsonEscaped(buf, &pos, msg)) return 0;

        const post = "\"}\n";
        if (pos + post.len > buf.len) return 0;
        @memcpy(buf[pos..][0..post.len], post);
        pos += post.len;
        return pos;
    }

    fn formatQueuedMessage(msg: QueuedMessage, resp_buf: []u8) usize {
        var pos: usize = 0;
        const prefix = "{\"ok\":true,\"sender\":\"";
        @memcpy(resp_buf[pos..][0..prefix.len], prefix);
        pos += prefix.len;

        const hex = std.fmt.bytesToHex(msg.sender_pubkey, .lower);
        @memcpy(resp_buf[pos..][0..hex.len], &hex);
        pos += hex.len;

        const data_pre = "\",\"data\":\"";
        @memcpy(resp_buf[pos..][0..data_pre.len], data_pre);
        pos += data_pre.len;

        if (!appendJsonEscaped(resp_buf, &pos, msg.data[0..msg.len])) {
            return formatError(resp_buf, "response buffer overflow");
        }

        const suffix = std.fmt.bufPrint(resp_buf[pos..], "\",\"timestamp\":{d}}}\n", .{msg.timestamp}) catch {
            return formatError(resp_buf, "response formatting error");
        };
        pos += suffix.len;
        return pos;
    }

    fn formatEmptyRecv(resp_buf: []u8) usize {
        const empty_msg = "{\"empty\":true}\n";
        const len = @min(empty_msg.len, resp_buf.len);
        @memcpy(resp_buf[0..len], empty_msg[0..len]);
        return len;
    }

    fn handleRecv(self: *ControlSocket, timeout_ms: u32, resp_buf: []u8) usize {
        _ = timeout_ms;
        if (self.popMessage()) |msg| {
            return formatQueuedMessage(msg, resp_buf);
        }
        return formatEmptyRecv(resp_buf);
    }

    fn formatAppInfo(resp_buf: []u8) usize {
        const written = std.fmt.bufPrint(resp_buf, "{{\"protocol\":{d},\"maxPayload\":{d},\"transfers\":{d}}}\n", .{
            app_channel.PROTOCOL_VERSION,
            app_channel.MAX_APP_PAYLOAD,
            transfer_wire.PROTOCOL_VERSION,
        }) catch return formatError(resp_buf, "response formatting error");
        return written.len;
    }

    fn handleAppRecv(self: *ControlSocket, channel: []const u8, resp_buf: []u8) usize {
        if (channel.len == 0) {
            return formatError(resp_buf, "missing channel in APPRECV command");
        }
        if (!app_channel.isValidChannel(channel)) {
            return formatError(resp_buf, "invalid channel name");
        }
        if (self.popAppMessage(channel)) |msg| {
            return formatQueuedMessage(msg, resp_buf);
        }
        return formatEmptyRecv(resp_buf);
    }

    fn handleAppSend(self: *ControlSocket, rest: []const u8, resp_buf: []u8) usize {
        const trimmed = std.mem.trimStart(u8, rest, " \t");
        const key_space = std.mem.indexOf(u8, trimmed, " ") orelse {
            return formatError(resp_buf, "missing channel in APPSEND command");
        };

        const dest_key_str = trimmed[0..key_space];
        const after_key = std.mem.trimStart(u8, trimmed[key_space + 1 ..], " \t");
        const chan_space = std.mem.indexOf(u8, after_key, " ") orelse {
            return formatError(resp_buf, "missing payload in APPSEND command");
        };

        const channel = after_key[0..chan_space];
        const payload = after_key[chan_space + 1 ..];

        if (!app_channel.isValidChannel(channel)) {
            return formatError(resp_buf, "invalid channel name");
        }
        if (payload.len == 0) {
            return formatError(resp_buf, "empty payload");
        }

        var frame_buf: [app_channel.MAX_PLAINTEXT]u8 = undefined;
        const frame = app_channel.encode(channel, payload, &frame_buf) catch |err| switch (err) {
            error.InvalidChannel => return formatError(resp_buf, "invalid channel name"),
            error.EmptyPayload => return formatError(resp_buf, "empty payload"),
            error.InvalidUtf8 => return formatError(resp_buf, "payload must be valid UTF-8"),
            error.Oversize => return formatError(resp_buf, "payload exceeds maximum application frame length"),
        };

        const dest_key = parsePubkey(dest_key_str) orelse {
            return formatError(resp_buf, "invalid destination public key");
        };
        return self.encryptAndSend(dest_key, frame, resp_buf);
    }

    fn parseTransferId(text: []const u8) ?[16]u8 {
        if (text.len != 32) return null;
        var id: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&id, text) catch return null;
        return id;
    }

    fn transferErrorText(err: Transfers.Error) []const u8 {
        return switch (err) {
            error.OutOfMemory => "out of memory",
            error.InvalidChannel => "invalid channel name",
            error.TooLarge => "transfer exceeds the size limit",
            error.Busy => "no transfer capacity; finish or cancel another transfer",
            error.UnknownTransfer => "unknown transfer",
            error.InvalidState => "transfer is not in a state that allows this",
            error.InvalidOffset => "offset does not continue the staged bytes",
            error.Incomplete => "transfer bytes are incomplete",
            error.HashMismatch => "staged bytes do not match the declared sha256",
        };
    }

    fn handleTransferCommand(self: *ControlSocket, cmd: []const u8, buf: []u8) usize {
        self.transfers_touched.store(true, .release);
        var args = std.mem.tokenizeAny(u8, cmd, " \t");
        const verb = args.next() orelse return formatError(buf, "unknown command");
        const b64 = std.base64.standard;

        if (std.mem.eql(u8, verb, "XFERINFO")) {
            const w = std.fmt.bufPrint(buf, "{{\"protocol\":{d},\"chunk\":{d},\"maxBytes\":{d},\"maxIo\":{d}}}\n", .{
                transfer_wire.PROTOCOL_VERSION, transfer_wire.CHUNK_SIZE, self.transfers.limits.max_transfer_bytes, MAX_TRANSFER_IO,
            }) catch return formatError(buf, "response formatting error");
            return w.len;
        }
        if (std.mem.eql(u8, verb, "XFERLISTEN")) {
            const channel = args.next() orelse return formatError(buf, "usage: XFERLISTEN <channel> <max_bytes>");
            const max = std.fmt.parseInt(u64, args.next() orelse "", 10) catch return formatError(buf, "usage: XFERLISTEN <channel> <max_bytes>");
            self.transfers.listen(channel, max) catch |err| return formatError(buf, transferErrorText(err));
            return formatOk(buf);
        }
        if (std.mem.eql(u8, verb, "XFEROFFER")) {
            const usage = "usage: XFEROFFER <pubkey> <channel> <size> <sha256> [meta_b64]";
            const peer = parsePubkey(args.next() orelse "") orelse return formatError(buf, "invalid destination public key");
            const channel = args.next() orelse return formatError(buf, usage);
            const size = std.fmt.parseInt(u64, args.next() orelse "", 10) catch return formatError(buf, usage);
            const hash_text = args.next() orelse return formatError(buf, usage);
            var sha: [32]u8 = undefined;
            if (hash_text.len != 64) return formatError(buf, "sha256 must be 64 hex characters");
            _ = std.fmt.hexToBytes(&sha, hash_text) catch return formatError(buf, "sha256 must be 64 hex characters");
            var meta: [transfer_wire.MAX_META]u8 = undefined;
            var meta_len: usize = 0;
            if (args.next()) |meta_b64| {
                meta_len = b64.Decoder.calcSizeForSlice(meta_b64) catch return formatError(buf, "invalid meta base64");
                if (meta_len > meta.len) return formatError(buf, "meta exceeds 768 bytes");
                b64.Decoder.decode(meta[0..meta_len], meta_b64) catch return formatError(buf, "invalid meta base64");
            }
            const peer_exists = blk: {
                self.membership.lock.lockSharedUncancelable(zio());
                defer self.membership.lock.unlockShared(zio());
                break :blk self.membership.peers.get(peer) != null;
            };
            if (!peer_exists) return formatError(buf, "peer not found in membership table");
            const id = self.transfers.offer(peer, channel, size, sha, meta[0..meta_len], nowUnixSecs()) catch |err| return formatError(buf, transferErrorText(err));
            const hex = std.fmt.bytesToHex(id, .lower);
            const w = std.fmt.bufPrint(buf, "{{\"ok\":true,\"id\":\"{s}\"}}\n", .{&hex}) catch return formatError(buf, "response formatting error");
            return w.len;
        }
        if (std.mem.eql(u8, verb, "XFERRECV")) return self.formatTransferRecv(args.next() orelse "", buf);
        const id = parseTransferId(args.next() orelse "") orelse return formatError(buf, "invalid transfer id");
        if (std.mem.eql(u8, verb, "XFERPUT")) {
            const offset = std.fmt.parseInt(u64, args.next() orelse "", 10) catch return formatError(buf, "usage: XFERPUT <id> <offset> <base64>");
            const data_b64 = args.next() orelse return formatError(buf, "usage: XFERPUT <id> <offset> <base64>");
            const n = b64.Decoder.calcSizeForSlice(data_b64) catch return formatError(buf, "invalid base64");
            if (n == 0 or n > MAX_TRANSFER_IO) return formatError(buf, "each XFERPUT carries 1 to 49152 bytes");
            var bytes: [MAX_TRANSFER_IO]u8 = undefined;
            b64.Decoder.decode(bytes[0..n], data_b64) catch return formatError(buf, "invalid base64");
            const staged = self.transfers.put(id, offset, bytes[0..n]) catch |err| return formatError(buf, transferErrorText(err));
            const w = std.fmt.bufPrint(buf, "{{\"ok\":true,\"staged\":{d}}}\n", .{staged}) catch return formatError(buf, "response formatting error");
            return w.len;
        }
        if (std.mem.eql(u8, verb, "XFERSTART")) {
            self.transfers.start(id, nowMonotonicNs()) catch |err| return formatError(buf, transferErrorText(err));
            return formatOk(buf);
        }
        if (std.mem.eql(u8, verb, "XFERSTATUS")) {
            const st = self.transfers.status(id) orelse return formatError(buf, "unknown transfer");
            var pos: usize = 0;
            const head = std.fmt.bufPrint(buf, "{{\"ok\":true,\"state\":\"{s}\",\"size\":{d},\"staged\":{d},\"ackedChunks\":{d},\"chunks\":{d},\"retransmits\":{d}", .{
                @tagName(st.state), st.size, st.staged, st.acked_chunks, st.chunks, st.retransmits,
            }) catch return formatError(buf, "response formatting error");
            pos = head.len;
            if (st.failure) |reason| {
                const pre = ",\"error\":\"";
                if (pos + pre.len > buf.len) return formatError(buf, "response buffer overflow");
                @memcpy(buf[pos..][0..pre.len], pre);
                pos += pre.len;
                if (!appendJsonEscaped(buf, &pos, reason)) return formatError(buf, "response buffer overflow");
                if (pos + 1 > buf.len) return formatError(buf, "response buffer overflow");
                buf[pos] = '"';
                pos += 1;
            }
            if (pos + 2 > buf.len) return formatError(buf, "response buffer overflow");
            @memcpy(buf[pos..][0..2], "}\n");
            return pos + 2;
        }
        if (std.mem.eql(u8, verb, "XFERGET")) {
            const offset = std.fmt.parseInt(u64, args.next() orelse "", 10) catch return formatError(buf, "usage: XFERGET <id> <offset> <len>");
            const want = std.fmt.parseInt(usize, args.next() orelse "", 10) catch return formatError(buf, "usage: XFERGET <id> <offset> <len>");
            // Fit the base64 payload in the caller's response buffer.
            const room = if (buf.len > 96) (buf.len - 96) / 4 * 3 else 0;
            var bytes: [MAX_TRANSFER_IO]u8 = undefined;
            const cap = @min(@min(want, MAX_TRANSFER_IO), room);
            if (cap == 0) return formatError(buf, "requested length must be at least 1");
            const n = self.transfers.read(id, offset, bytes[0..cap]) catch |err| return formatError(buf, transferErrorText(err));
            const head = std.fmt.bufPrint(buf, "{{\"ok\":true,\"length\":{d},\"data\":\"", .{n}) catch return formatError(buf, "response formatting error");
            var pos = head.len;
            const encoded = b64.Encoder.encode(buf[pos..][0..b64.Encoder.calcSize(n)], bytes[0..n]);
            pos += encoded.len;
            @memcpy(buf[pos..][0..3], "\"}\n");
            return pos + 3;
        }
        if (std.mem.eql(u8, verb, "XFERDONE")) {
            if (!self.transfers.release(id)) return formatError(buf, "unknown or unfinished transfer");
            return formatOk(buf);
        }
        if (std.mem.eql(u8, verb, "XFERCANCEL")) {
            if (!self.transfers.cancel(id)) return formatError(buf, "unknown transfer");
            return formatOk(buf);
        }
        return formatError(buf, "unknown command");
    }

    fn formatTransferRecv(self: *ControlSocket, channel: []const u8, buf: []u8) usize {
        if (!app_channel.isValidChannel(channel)) return formatError(buf, "invalid channel name");
        const info = self.transfers.nextComplete(channel) orelse return formatEmptyRecv(buf);
        const id = std.fmt.bytesToHex(info.id, .lower);
        const sender = std.fmt.bytesToHex(info.sender, .lower);
        const sha = std.fmt.bytesToHex(info.sha256, .lower);
        var meta_b64: [transfer_wire.MAX_META * 4 / 3 + 4]u8 = undefined;
        const meta = std.base64.standard.Encoder.encode(&meta_b64, info.meta[0..info.meta_len]);
        const w = std.fmt.bufPrint(buf, "{{\"ok\":true,\"id\":\"{s}\",\"sender\":\"{s}\",\"size\":{d},\"sha256\":\"{s}\",\"meta\":\"{s}\"}}\n", .{
            &id, &sender, info.size, &sha, meta,
        }) catch return formatError(buf, "response formatting error");
        return w.len;
    }

    fn formatOk(buf: []u8) usize {
        const ok = "{\"ok\":true}\n";
        @memcpy(buf[0..ok.len], ok);
        return ok.len;
    }

    fn formatMsgs(self: *ControlSocket, resp_buf: []u8) usize {
        self.queue_lock.lockUncancelable(zio());
        defer self.queue_lock.unlock(zio());

        var pos: usize = 0;
        const header = std.fmt.bufPrint(resp_buf, "{{\"count\":{d},\"messages\":[", .{self.queue_count}) catch return 0;
        pos += header.len;

        var idx = self.queue_head;
        var i: usize = 0;
        while (i < self.queue_count) : (i += 1) {
            if (i > 0) {
                if (pos >= resp_buf.len) break;
                resp_buf[pos] = ',';
                pos += 1;
            }
            const m = &self.queue[idx];
            const hex = std.fmt.bytesToHex(m.sender_pubkey, .lower);
            const entry = std.fmt.bufPrint(resp_buf[pos..], "{{\"sender\":\"{s}\",\"len\":{d},\"timestamp\":{d}}}", .{
                &hex,
                m.len,
                m.timestamp,
            }) catch break;
            pos += entry.len;
            idx = (idx + 1) % MAX_QUEUED_MESSAGES;
        }

        const footer = "]}\n";
        if (pos + footer.len <= resp_buf.len) {
            @memcpy(resp_buf[pos..][0..footer.len], footer);
            pos += footer.len;
        }
        return pos;
    }

    fn handleSend(self: *ControlSocket, rest: []const u8, resp_buf: []u8) usize {
        const trimmed = std.mem.trim(u8, rest, " \t\r\n");
        const space_idx = std.mem.indexOf(u8, trimmed, " ") orelse {
            return formatError(resp_buf, "missing payload in SEND command");
        };

        const dest_key_str = trimmed[0..space_idx];
        const payload = std.mem.trim(u8, trimmed[space_idx + 1 ..], " \t\r\n");

        if (payload.len == 0) {
            return formatError(resp_buf, "empty payload");
        }
        if (payload.len > MAX_MESSAGE_PAYLOAD) {
            return formatError(resp_buf, "payload exceeds maximum length (1024 bytes)");
        }

        const dest_key = parsePubkey(dest_key_str) orelse {
            return formatError(resp_buf, "invalid destination public key");
        };

        return self.encryptAndSend(dest_key, payload, resp_buf);
    }

    fn encryptAndSend(self: *ControlSocket, dest_key: [32]u8, payload: []const u8, resp_buf: []u8) usize {
        if (self.seal(dest_key, payload)) |err| return formatError(resp_buf, err);
        const ok_msg = "{\"ok\":true}\n";
        const len = @min(ok_msg.len, resp_buf.len);
        @memcpy(resp_buf[0..len], ok_msg[0..len]);
        return len;
    }

    /// Encrypt 0x50 plaintext for `dest_key` and send it directly and/or via a relay.
    /// Returns null on success, or the reason it could not be sent.
    fn seal(self: *ControlSocket, dest_key: [32]u8, payload: []const u8) ?[]const u8 {
        if (payload.len > MAX_MESSAGE_PAYLOAD) return "payload exceeds maximum length (1024 bytes)";

        // SECURITY (P0-7 / H7): hold membership.lock (shared) only long enough
        // to copy peer + relay routing fields by value, releasing before AEAD
        // sealing and datagram I/O.
        var peer_wg: [32]u8 = undefined;
        var peer_ep: ?messages.Endpoint = null;
        var peer_nat_type: messages.NatType = .unknown;
        var relay_ep: ?messages.Endpoint = null;
        var relay_pubkey: [32]u8 = undefined;
        var has_relay = false;
        {
            self.membership.lock.lockSharedUncancelable(zio());
            defer self.membership.lock.unlockShared(zio());
            const peer = self.membership.peers.get(dest_key) orelse return "peer not found in membership table";
            const relay_opt = Relay.selectRelayForPair(&self.membership.peers, self.our_pubkey, dest_key);
            if (peer.state != .alive and peer.state != .suspected and relay_opt == null) return "peer is not active";
            peer_wg = peer.wg_pubkey orelse return "peer wireguard key not known yet";
            peer_ep = peer.gossip_endpoint orelse peer.public_endpoint;
            peer_nat_type = peer.nat_type;
            if (relay_opt) |relay| {
                has_relay = true;
                relay_pubkey = relay.pubkey;
                relay_ep = relay.gossip_endpoint orelse relay.public_endpoint;
            }
        }
        if (peer_ep == null and !has_relay) return "peer endpoint not known";

        var msg_buf: [1 + 32 + 32 + 12 + MAX_MESSAGE_PAYLOAD + 16]u8 = undefined;
        var nonce: [12]u8 = undefined;
        // SECURITY (P1-2): use OS CSPRNG for ChaCha20-Poly1305 AEAD nonces.
        zio().randomSecure(&nonce) catch return "csprng unavailable";
        const total_len = AppPacket.seal(self.our_pubkey, self.our_wg_private, dest_key, peer_wg, nonce, payload, &msg_buf) catch return "key exchange computation failed";

        const sender_pair = blk: {
            if (comptime is_windows) {
                self.win_state_lock.lockUncancelable(zio());
                defer self.win_state_lock.unlock(zio());
                break :blk .{ .f = self.win_send_fn, .ctx = self.win_send_ctx };
            } else {
                break :blk .{ .f = self.send_fn, .ctx = self.send_ctx };
            }
        };
        const send_fn = sender_pair.f orelse return "daemon sender not configured";
        const send_ctx = sender_pair.ctx.?;

        var sent_direct = false;
        if (peer_ep) |ep| {
            sent_direct = send_fn(send_ctx, msg_buf[0..total_len], ep);
        }
        var sent_relay = false;

        if (peer_nat_type != .public or !sent_direct) {
            if (has_relay) {
                if (relay_ep) |r_ep| {
                    if (!std.mem.eql(u8, &relay_pubkey, &dest_key)) {
                        sent_relay = send_fn(send_ctx, msg_buf[0..total_len], r_ep);
                    }
                }
            }
        }

        if (!sent_direct and !sent_relay) return "udp transmission failed";
        return null;
    }

    fn formatPeers(self: *ControlSocket, buf: []u8) usize {
        var pos: usize = 0;
        if (pos >= buf.len) return 0;
        buf[pos] = '[';
        pos += 1;

        {
            self.membership.lock.lockSharedUncancelable(zio());
            defer self.membership.lock.unlockShared(zio());

            var first = true;
            var iter = self.membership.peers.iterator();
            while (iter.next()) |entry| {
                const peer = entry.value_ptr;
                if (peer.state != .alive) continue;

                if (!first) {
                    if (pos >= buf.len) break;
                    buf[pos] = ',';
                    pos += 1;
                }
                first = false;

                const pubkey_hex = std.fmt.bytesToHex(peer.pubkey, .lower);
                const written = std.fmt.bufPrint(buf[pos..], "{{\"pubkey\":\"{s}\",\"mesh_ip\":\"{d}.{d}.{d}.{d}\",\"state\":\"alive\"}}", .{
                    &pubkey_hex,
                    peer.mesh_ip[0],
                    peer.mesh_ip[1],
                    peer.mesh_ip[2],
                    peer.mesh_ip[3],
                }) catch return 0;
                pos += written.len;

                if (pos > buf.len - 256) break;
            }
        }

        if (pos + 2 > buf.len) return 0;
        buf[pos] = ']';
        pos += 1;
        buf[pos] = '\n';
        pos += 1;
        return pos;
    }

    fn formatStatus(self: *ControlSocket, buf: []u8, from_worker: bool) usize {
        var alive: usize = 0;
        var suspected: usize = 0;
        var dead: usize = 0;
        {
            self.membership.lock.lockSharedUncancelable(zio());
            defer self.membership.lock.unlockShared(zio());
            alive = self.membership.countByState(.alive);
            suspected = self.membership.countByState(.suspected);
            dead = self.membership.countByState(.dead);
        }
        const queued_msgs = self.getMessageCount();

        const our_pubkey_hex = std.fmt.bytesToHex(self.our_pubkey, .lower);
        var relay_buf: [512]u8 = undefined;
        const relay = self.formatRelayStatus(&relay_buf, from_worker);
        const written = std.fmt.bufPrint(buf, "{{\"running\":true,\"pubkey\":\"{s}\",\"mesh_ip\":\"{d}.{d}.{d}.{d}\",\"peers\":{{\"alive\":{d},\"suspected\":{d},\"dead\":{d}}},\"queued_msgs\":{d}{s}}}\n", .{
            &our_pubkey_hex,
            self.our_mesh_ip[0],
            self.our_mesh_ip[1],
            self.our_mesh_ip[2],
            self.our_mesh_ip[3],
            alive,
            suspected,
            dead,
            queued_msgs,
            relay,
        }) catch return 0;

        return written.len;
    }

    /// `,"relay":{...}` with forwarding counters, or empty without a relay core.
    fn formatRelayStatus(self: *ControlSocket, buf: []u8, from_worker: bool) []const u8 {
        if (from_worker) {
            const snap = blk: {
                self.win_state_lock.lockUncancelable(zio());
                defer self.win_state_lock.unlock(zio());
                break :blk self.win_relay_snapshot;
            };
            return snap.format(buf);
        }
        const core = self.relay_core orelse return "";
        const snap = RelayStatusSnapshot.fromCore(core, self.relay_forwarding);
        return snap.format(buf);
    }

    pub fn deinit(self: *ControlSocket, allocator: std.mem.Allocator) void {
        if (comptime is_windows) {
            if (self.control_thread) |thread| {
                self.windows_stopping.store(true, .release);
                // If the worker is mid-reply (e.g. flushing the STOP acknowledgement
                // that triggered this shutdown), grant a short grace window before
                // cancelling synchronous I/O so the client reads its reply cleanly.
                const reply_grace_ns = nowMonotonicNs() + 100 * std.time.ns_per_ms;
                while (!self.windows_exited.load(.acquire)) {
                    if (!self.windows_writing_reply.load(.acquire) or nowMonotonicNs() >= reply_grace_ns) {
                        _ = win.CancelSynchronousIo(thread.getHandle());
                    }
                    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(5 * std.time.ns_per_ms), .awake) catch {};
                }
                thread.join();
                self.control_thread = null;
            }
            if (self.server) |pipe| {
                _ = win.CloseHandle(pipe);
                self.server = null;
            }
        } else {
            for (&self.unix_clients) |*slot| {
                self.closeUnixClient(slot);
            }
            self.unix_active_clients = 0;
            if (self.server) |sock| {
                if (self.unix_mux_fd >= 0) {
                    unixMuxRemove(self.unix_mux_fd, sock, .read);
                }
                closeSocket(sock);
                self.server = null;
            }
            if (self.unix_mux_fd >= 0) {
                closeSocket(self.unix_mux_fd);
                self.unix_mux_fd = -1;
            }
            self.last_empty_poll_ns = 0;
            self.poll_skips = 0;
            if (self.bound_socket_stat) |stat| {
                unlinkOwnedUnixSocket(self.socket_path, stat);
                self.bound_socket_stat = null;
            }
        }
        if (self.socket_path_owned) {
            allocator.free(self.socket_path);
            self.socket_path_owned = false;
        }
        self.transfers.deinit();
        if (self.command_buf) |b| self.allocator.free(b);
        if (self.response_buf) |b| self.allocator.free(b);
        self.command_buf = null;
        self.response_buf = null;
        std.crypto.secureZero(u8, &self.our_wg_private);
    }
};

const UnixPeerInfo = if (!is_windows) struct {
    uid: std.c.uid_t,
    owner_authorized: bool,
} else struct {};

fn peerUidCanStop(peer_uid: std.c.uid_t, daemon_uid: std.c.uid_t) bool {
    return peer_uid == 0 or peer_uid == daemon_uid;
}

fn peerCredUnix(client: posix.socket_t) ?UnixPeerInfo {
    if (comptime is_windows) return null;

    if (comptime is_linux) {
        const LinuxPeerCred = extern struct {
            pid: std.c.pid_t,
            uid: std.c.uid_t,
            gid: std.c.gid_t,
        };

        var cred: LinuxPeerCred = undefined;
        var len: std.c.socklen_t = @sizeOf(LinuxPeerCred);
        if (std.c.getsockopt(client, std.os.linux.SOL.SOCKET, std.os.linux.SO.PEERCRED, &cred, &len) != 0) {
            return null;
        }
        if (len < @sizeOf(LinuxPeerCred)) return null;
        return .{
            .uid = cred.uid,
            .owner_authorized = peerUidCanStop(cred.uid, std.c.geteuid()),
        };
    }

    if (comptime has_getpeereid) {
        var uid: std.c.uid_t = undefined;
        var gid: std.c.gid_t = undefined;
        if (unix_peer.getpeereid(@intCast(client), &uid, &gid) != 0) {
            return null;
        }
        return .{
            .uid = uid,
            .owner_authorized = peerUidCanStop(uid, std.c.geteuid()),
        };
    }

    return null;
}

fn stopAuthorizedUnix(client: posix.socket_t) bool {
    if (comptime is_windows) return false;
    const info = peerCredUnix(client) orelse return false;
    return info.owner_authorized;
}

pub fn request(allocator: std.mem.Allocator, command_raw: []const u8, out: []u8) !usize {
    const command = std.mem.trimEnd(u8, command_raw, "\r\n");
    if (command.len == 0 or std.mem.indexOfAny(u8, command, "\r\n") != null) {
        return error.InvalidCommand;
    }

    if (try controlPathFromEnv(allocator)) |env_path| {
        defer allocator.free(env_path);
        const result = if (comptime is_windows)
            requestWindows(env_path, command, out)
        else
            requestUnixPath(env_path, command, out);
        return result catch |err| switch (err) {
            // Do not let status/down fall through to the default kernel device.
            error.ControlSocketUnavailable => error.ExplicitControlSocketUnavailable,
            else => err,
        };
    }

    if (comptime is_windows) {
        return requestWindows(DEFAULT_SOCKET_PATH, command, out);
    } else {
        return requestUnixDefault(allocator, command, out);
    }
}

fn requestUnixDefault(allocator: std.mem.Allocator, command: []const u8, out: []u8) !usize {
    if (requestUnixPath(DEFAULT_SOCKET_PATH, command, out)) |n| {
        return n;
    } else |err| switch (err) {
        error.ControlSocketUnavailable => {},
        else => return err,
    }

    const config_dir = Config.defaultConfigDir(allocator) catch return error.ControlSocketUnavailable;
    defer allocator.free(config_dir);
    const fallback_path = try std.fs.path.join(allocator, &.{ config_dir, "meshguard.sock" });
    defer allocator.free(fallback_path);

    return requestUnixPath(fallback_path, command, out) catch |err| switch (err) {
        error.ControlSocketUnavailable => error.ControlSocketUnavailable,
        else => err,
    };
}

fn requestUnixPath(path: []const u8, command: []const u8, out: []u8) !usize {
    const addr = initUnixSocketAddress(path) catch return error.ControlSocketUnavailable;
    const sock = try linuxSocket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    defer closeSocket(sock);
    setNoSigpipe(sock);

    if (std.c.connect(sock, @ptrCast(&addr.addr), addr.len) != 0) {
        return error.ControlSocketUnavailable;
    }

    writeSocket(sock, command);
    writeSocket(sock, "\n");

    var poll_timeout: i32 = 1000;
    if (std.mem.startsWith(u8, command, "RECV")) {
        const trimmed = std.mem.trim(u8, command[4..], " \t");
        if (std.fmt.parseInt(u32, trimmed, 10)) |to| {
            poll_timeout = @intCast(to + 1000);
        } else |_| {
            poll_timeout = 6000;
        }
    }

    return readUnixLine(sock, out, poll_timeout);
}

fn readUnixLine(sock: posix.socket_t, out: []u8, poll_timeout: i32) !usize {
    var fds = [_]posix.pollfd{.{
        .fd = sock,
        .events = posix.POLL.IN,
        .revents = 0,
    }};
    const deadline = nowMilliSecs() + poll_timeout;
    var used: usize = 0;
    while (used < out.len) {
        fds[0].revents = 0;
        const remaining: i32 = @intCast(@max(0, deadline - nowMilliSecs()));
        const ready = posix.poll(&fds, remaining) catch return error.ControlSocketUnavailable;
        if (ready == 0 or (fds[0].revents & posix.POLL.IN) == 0) return error.ControlSocketUnavailable;
        const n = readSocket(sock, out[used..]) catch return error.ReadFailed;
        if (n == 0) return error.ReadFailed;
        used += n;
        // Commands and responses are newline-delimited streams.
        if (std.mem.indexOfScalar(u8, out[0..used], '\n')) |end| return end + 1;
    }
    return error.ResponseTooLarge;
}

fn windowsPipeNameZ(path: []const u8, buf: []u16) ![:0]u16 {
    if (path.len == 0 or buf.len < 2) return error.NameTooLong;
    const n = try std.unicode.utf8ToUtf16Le(buf[0 .. buf.len - 1], path);
    buf[n] = 0;
    return buf[0..n :0];
}

fn requestWindows(path: []const u8, command: []const u8, out: []u8) !usize {
    if (comptime !is_windows) unreachable;

    var name_buf: [512]u16 = undefined;
    const pipe_name = windowsPipeNameZ(path, &name_buf) catch return error.ControlSocketUnavailable;
    var attempts: usize = 0;
    var handle: win.HANDLE = win.windows.INVALID_HANDLE_VALUE;
    while (attempts < 50) : (attempts += 1) {
        handle = win.CreateFileW(
            pipe_name,
            0x80000000 | 0x40000000, // GENERIC_READ | GENERIC_WRITE
            0,
            null,
            3, // OPEN_EXISTING
            0x00000080 | win.SECURITY_SQOS_PRESENT | win.SECURITY_IDENTIFICATION, // FILE_ATTRIBUTE_NORMAL + no impersonation
            null,
        );
        if (handle != win.windows.INVALID_HANDLE_VALUE) break;

        const err = win.GetLastError();
        if (err == win.ERROR_ACCESS_DENIED) {
            return error.AccessDenied;
        } else if (err == @as(win.windows.Win32Error, @fromBackingInt(@intCast(231)))) { // ERROR_PIPE_BUSY
            _ = win.WaitNamedPipeW(pipe_name, 500);
        } else {
            const waited = win.WaitNamedPipeW(pipe_name, 500);
            if (waited == win.FALSE) {
                std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(50 * std.time.ns_per_ms), .awake) catch {};
            }
        }
    }
    if (handle == win.windows.INVALID_HANDLE_VALUE) {
        return error.ControlSocketUnavailable;
    }
    defer _ = win.CloseHandle(handle);

    // Any local process can create "\\.\pipe\meshguard" while the daemon is not
    // running and answer as if it were the daemon (feeding RECV results to an
    // administrator's `meshguard agent`, for example). Only talk to a server that
    // runs as this user, as LocalSystem, or as an administrator.
    if (!windowsPipeServerTrusted(handle)) return error.ControlSocketUntrusted;

    var bytes_written: win.DWORD = 0;
    if (win.WriteFile(handle, @ptrCast(command.ptr), @intCast(command.len), &bytes_written, null) == @as(win.BOOL, @fromBackingInt(@intCast(0)))) {
        return error.WriteFailed;
    }
    if (win.WriteFile(handle, @ptrCast("\n".ptr), 1, &bytes_written, null) == @as(win.BOOL, @fromBackingInt(@intCast(0)))) {
        return error.WriteFailed;
    }

    return readWindowsLine(handle, out);
}

/// TOKEN_USER (a SID_AND_ATTRIBUTES whose first field is the PSID) plus the SID it
/// points at, which GetTokenInformation lays out right after the header.
const TokenUserBuffer = [128]u8;

fn tokenUserSid(token: win.HANDLE, buf: *align(8) TokenUserBuffer) ?*anyopaque {
    var needed: win.DWORD = 0;
    if (win.GetTokenInformation(token, win.TokenUser, @ptrCast(buf), @intCast(buf.len), &needed) == win.FALSE) return null;
    const sid_field: *const ?*anyopaque = @ptrCast(@alignCast(buf));
    return sid_field.*;
}

/// Build a protected Windows SECURITY_DESCRIPTOR granting full pipe access ONLY
/// to LocalSystem, elevated Builtin Administrators, and the daemon's own user SID.
/// Caller must free the returned pointer with `win.LocalFree`.
fn windowsPipeCreateSecurityDescriptor() !*anyopaque {
    if (comptime !is_windows) unreachable;

    var our_token: win.HANDLE = undefined;
    if (win.OpenProcessToken(win.GetCurrentProcess(), win.TOKEN_QUERY, &our_token) == win.FALSE) {
        return error.SecuritySetupFailed;
    }
    defer _ = win.CloseHandle(our_token);

    var our_user: TokenUserBuffer align(8) = undefined;
    const our_sid = tokenUserSid(our_token, &our_user) orelse return error.SecuritySetupFailed;

    var sddl_utf8_buf: [512]u8 = undefined;
    const sddl_utf8 = blk: {
        if (win.IsWellKnownSid(our_sid, win.WinLocalSystemSid) != win.FALSE) {
            break :blk "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
        }
        var sid_wptr: ?[*]u16 = null;
        if (win.ConvertSidToStringSidW(our_sid, &sid_wptr) == win.FALSE or sid_wptr == null) {
            return error.SecuritySetupFailed;
        }
        defer _ = win.LocalFree(@ptrCast(sid_wptr.?));

        const sid_w = sid_wptr.?;
        var sid_wlen: usize = 0;
        while (sid_wlen < 256 and sid_w[sid_wlen] != 0) : (sid_wlen += 1) {}
        if (sid_wlen == 0 or sid_wlen >= 256) return error.SecuritySetupFailed;

        var sid_ascii: [256]u8 = undefined;
        for (0..sid_wlen) |i| {
            const ch = sid_w[i];
            if (ch > 0x7f) return error.SecuritySetupFailed;
            sid_ascii[i] = @intCast(ch);
        }
        break :blk std.fmt.bufPrint(
            &sddl_utf8_buf,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{s})",
            .{sid_ascii[0..sid_wlen]},
        ) catch return error.SecuritySetupFailed;
    };

    var sddl_wbuf: [512]u16 = undefined;
    const sddl_z = windowsPipeNameZ(sddl_utf8, &sddl_wbuf) catch return error.SecuritySetupFailed;

    var sd: ?*anyopaque = null;
    if (win.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl_z,
        win.SDDL_REVISION_1,
        &sd,
        null,
    ) == win.FALSE or sd == null) {
        return error.SecuritySetupFailed;
    }
    return sd.?;
}

/// True when `token` belongs to the same user account as this process,
/// LocalSystem, or an elevated member of BUILTIN\Administrators.
/// Pass `is_impersonation_token = true` for tokens obtained from `OpenThreadToken`
/// so `CheckTokenMembership` queries them directly with `TOKEN_QUERY` only.
fn windowsTokenIsOwnerOrAdmin(token: win.HANDLE, is_impersonation_token: bool) bool {
    if (comptime !is_windows) return false;

    var peer_user: TokenUserBuffer align(8) = undefined;
    const peer_sid = tokenUserSid(token, &peer_user) orelse return false;

    // Same account as this process.
    var our_token: win.HANDLE = undefined;
    if (win.OpenProcessToken(win.GetCurrentProcess(), win.TOKEN_QUERY, &our_token) != win.FALSE) {
        defer _ = win.CloseHandle(our_token);
        var our_user: TokenUserBuffer align(8) = undefined;
        if (tokenUserSid(our_token, &our_user)) |our_sid| {
            if (win.EqualSid(peer_sid, our_sid) != win.FALSE) return true;
        }
    }

    // LocalSystem (Windows service).
    if (win.IsWellKnownSid(peer_sid, win.WinLocalSystemSid) != win.FALSE) return true;

    // Elevated member of BUILTIN\Administrators. CheckTokenMembership requires
    // an impersonation-level token: use `token` directly when it already is one,
    // or duplicate primary process tokens at SecurityIdentification level.
    var duplicated: ?win.HANDLE = null;
    defer if (duplicated) |dup| {
        _ = win.CloseHandle(dup);
    };
    const check_token = if (is_impersonation_token) token else blk: {
        var impersonation: win.HANDLE = undefined;
        if (win.DuplicateToken(token, win.SecurityIdentification, &impersonation) == win.FALSE) return false;
        duplicated = impersonation;
        break :blk impersonation;
    };
    var admins: [win.SECURITY_MAX_SID_SIZE]u8 align(8) = undefined;
    var admins_len: win.DWORD = @intCast(admins.len);
    if (win.CreateWellKnownSid(win.WinBuiltinAdministratorsSid, null, @ptrCast(&admins), &admins_len) == win.FALSE) return false;
    var is_member: win.BOOL = win.FALSE;
    if (win.CheckTokenMembership(check_token, @ptrCast(&admins), &is_member) == win.FALSE) return false;
    return is_member != win.FALSE;
}

/// True when the process serving `handle` runs as the same user as we do, as
/// LocalSystem, or as a member of BUILTIN\Administrators.
fn windowsPipeServerTrusted(handle: win.HANDLE) bool {
    if (comptime !is_windows) return false;

    var server_pid: win.DWORD = 0;
    if (win.GetNamedPipeServerProcessId(handle, &server_pid) == win.FALSE) return false;
    const process = win.OpenProcess(win.PROCESS_QUERY_LIMITED_INFORMATION, win.FALSE, server_pid) orelse return false;
    defer _ = win.CloseHandle(process);

    var server_token: win.HANDLE = undefined;
    if (win.OpenProcessToken(process, win.TOKEN_QUERY | win.TOKEN_DUPLICATE, &server_token) == win.FALSE) return false;
    defer _ = win.CloseHandle(server_token);

    return windowsTokenIsOwnerOrAdmin(server_token, false);
}

/// Fallback client-authorization check via `ImpersonateNamedPipeClient` +
/// `OpenThreadToken(..., TOKEN_QUERY)` + `RevertToSelf`. Must be called AFTER
/// at least one `ReadFile` on `handle` (Win32 binds impersonation to the last
/// read message and fails with `ERROR_CANNOT_IMPERSONATE` beforehand).
fn windowsPipeClientAuthorizedViaImpersonation(handle: win.HANDLE) bool {
    if (comptime !is_windows) return false;

    if (win.ImpersonateNamedPipeClient(handle) == win.FALSE) return false;
    var thread_token: win.HANDLE = undefined;
    const opened = win.OpenThreadToken(win.GetCurrentThread(), win.TOKEN_QUERY, win.TRUE, &thread_token);
    // Revert immediately before querying our own process token or checking group
    // membership: a SecurityIdentification thread token cannot open securable
    // objects (OpenProcessToken fails with ERROR_BAD_IMPERSONATION_LEVEL).
    _ = win.RevertToSelf();
    if (opened == win.FALSE) return false;
    defer _ = win.CloseHandle(thread_token);
    return windowsTokenIsOwnerOrAdmin(thread_token, true);
}

/// True when the client connected to named pipe `handle` runs as the same user
/// as the daemon, as LocalSystem, or as an elevated member of BUILTIN\Administrators.
/// Must be called AFTER `ReadFile` so the impersonation fallback is valid when
/// `OpenProcess` returns `ERROR_ACCESS_DENIED` (elevated client -> non-elevated daemon).
fn windowsPipeClientAuthorized(handle: win.HANDLE) bool {
    if (comptime !is_windows) return false;

    var client_pid: win.DWORD = 0;
    if (win.GetNamedPipeClientProcessId(handle, &client_pid) != win.FALSE) {
        if (win.OpenProcess(win.PROCESS_QUERY_LIMITED_INFORMATION, win.FALSE, client_pid)) |process| {
            defer _ = win.CloseHandle(process);
            var client_token: win.HANDLE = undefined;
            if (win.OpenProcessToken(process, win.TOKEN_QUERY | win.TOKEN_DUPLICATE, &client_token) != win.FALSE) {
                defer _ = win.CloseHandle(client_token);
                return windowsTokenIsOwnerOrAdmin(client_token, false);
            }
        }
    }

    return windowsPipeClientAuthorizedViaImpersonation(handle);
}

fn readWindowsLine(handle: win.HANDLE, out: []u8) !usize {
    return readWindowsLineWithStop(handle, out, null);
}

fn readWindowsLineWithStop(handle: win.HANDLE, out: []u8, stop: ?*const std.atomic.Value(bool)) !usize {
    const deadline = nowMilliSecs() + 1000;
    var used: usize = 0;
    while (used < out.len) {
        if (stop) |s| {
            if (s.load(.acquire)) return error.ControlSocketUnavailable;
        }
        var available: win.DWORD = 0;
        if (win.PeekNamedPipe(handle, null, 0, null, &available, null) == win.FALSE) return error.ReadFailed;
        if (available == 0) {
            if (nowMilliSecs() >= deadline) return error.ControlSocketUnavailable;
            std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(5 * std.time.ns_per_ms), .awake) catch {};
            continue;
        }
        var bytes_read: win.DWORD = 0;
        const capacity: win.DWORD = @intCast(@min(out.len - used, available));
        if (win.ReadFile(handle, @ptrCast(out[used..].ptr), capacity, &bytes_read, null) == win.FALSE) return error.ReadFailed;
        if (bytes_read == 0) return error.ReadFailed;
        used += bytes_read;
        if (std.mem.indexOfScalar(u8, out[0..used], '\n')) |end| return end + 1;
        if (nowMilliSecs() >= deadline) return error.ControlSocketUnavailable;
    }
    return error.ResponseTooLarge;
}

pub const sendControlCommand = request;

test "Windows listener reserves its name and joins the worker during cleanup" {
    if (comptime !is_windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try std.fmt.allocPrint(allocator, "\\\\.\\pipe\\meshguard-test-{s}", .{temp.sub_path});
    defer allocator.free(path);
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();
    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(1)), .{ 10, 99, 0, 1 }, @as([32]u8, @splat(2)), path);
    defer control.deinit(allocator);
    try control.listen();
    var duplicate = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(1)), .{ 10, 99, 0, 1 }, @as([32]u8, @splat(2)), path);
    defer duplicate.deinit(allocator);
    try std.testing.expectError(error.BindFailed, duplicate.listen());
    control.deinit(allocator);
    try duplicate.listen();
}

test "Unix listener reclaims only stale sockets and cleans up only its own path" {
    if (comptime is_windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    // Bind under /tmp instead of .zig-cache/tmp so custom --cache-dir paths and
    // filesystems without AF_UNIX bind support (such as WSL2 drvfs mounts) work.
    const dir_path = try std.fmt.allocPrint(allocator, "/tmp/mg-ctrl-{s}", .{temp.sub_path});
    defer allocator.free(dir_path);
    var sock_dir = try std.Io.Dir.cwd().createDirPathOpen(zio(), dir_path, .{});
    defer {
        sock_dir.close(zio());
        std.Io.Dir.cwd().deleteTree(zio(), dir_path) catch {};
    }
    const path = try std.fmt.allocPrint(allocator, "{s}/control.sock", .{dir_path});
    defer allocator.free(path);
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();
    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(1)), .{ 10, 99, 0, 1 }, @as([32]u8, @splat(2)), path);
    defer control.deinit(allocator);
    try control.listen();
    var duplicate = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(1)), .{ 10, 99, 0, 1 }, @as([32]u8, @splat(2)), path);
    try std.testing.expectError(error.ControlSocketInUse, duplicate.listen());
    duplicate.deinit(allocator);
    try std.testing.expect((try existingUnixSocket(path)) != null);
    control.deinit(allocator);
    try std.testing.expect((try existingUnixSocket(path)) == null);

    // A closed listener leaves a stale socket, which may safely be reclaimed.
    const stale = try linuxSocket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    const addr = try initUnixSocketAddress(path);
    const rc = std.c.bind(stale, @ptrCast(&addr.addr), addr.len);
    closeSocket(stale);
    try std.testing.expectEqual(@as(c_int, 0), rc);
    try control.listen();

    // Replacing a bound socket with a regular file must survive deinit and relisten.
    try sock_dir.deleteFile(zio(), "control.sock");
    const file = try sock_dir.createFile(zio(), "control.sock", .{});
    file.close(zio());
    control.deinit(allocator);
    try std.testing.expectError(error.InvalidControlPath, control.listen());
    const stat = try sock_dir.statFile(zio(), "control.sock", .{ .follow_symlinks = false });
    try std.testing.expectEqual(std.Io.File.Kind.file, stat.kind);
}

test "control STOP response toggles stop flag" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(0x42)), .{ 10, 99, 1, 2 }, @as([32]u8, @splat(0)), "test.sock");

    var running = std.atomic.Value(bool).init(true);
    control.setStopFlag(&running);

    var buf: [8192]u8 = undefined;
    const n = control.formatCommandResponse("STOP", &buf, true);
    try std.testing.expectEqualStrings("{\"ok\":true,\"stopping\":true}\n", buf[0..n]);
    try std.testing.expect(!running.load(.acquire));
}

test "control STOP rejects unauthorized peers" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(0x42)), .{ 10, 99, 1, 2 }, @as([32]u8, @splat(0)), "test.sock");

    var running = std.atomic.Value(bool).init(true);
    control.setStopFlag(&running);

    var buf: [8192]u8 = undefined;
    const n = control.formatCommandResponse("STOP", &buf, false);
    try std.testing.expectEqualStrings("{\"ok\":false,\"error\":\"unauthorized\"}\n", buf[0..n]);
    try std.testing.expect(running.load(.acquire));
}

test "control STOP allows same uid or root" {
    try std.testing.expect(peerUidCanStop(1000, 1000));
    try std.testing.expect(peerUidCanStop(0, 1000));
    try std.testing.expect(!peerUidCanStop(1001, 1000));
}

test "control messaging and transfer commands require the daemon owner" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(0x42)), .{ 10, 99, 1, 2 }, @as([32]u8, @splat(0)), "test.sock");

    const peer_hex = "4242424242424242424242424242424242424242424242424242424242424242";
    const gated = [_][]const u8{
        "MSGS",
        "RECV",
        "RECV 10",
        "SEND " ++ peer_hex ++ " hello",
        "APPRECV example-v1",
        "APPSEND " ++ peer_hex ++ " example-v1 hello",
        "XFERINFO",
        "RELOAD",
    };
    var buf: [8192]u8 = undefined;
    for (gated) |cmd| {
        const n = control.formatCommandResponse(cmd, &buf, false);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "unauthorized") != null);
    }

    // Read-only queries stay available to every local user.
    const open = [_][]const u8{ "STATUS", "PEERS", "APPINFO" };
    for (open) |cmd| {
        const n = control.formatCommandResponse(cmd, &buf, false);
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "unauthorized") == null);
    }
}

test "control STATUS response includes peer counts" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(0x24)), .{ 10, 99, 3, 4 }, @as([32]u8, @splat(0)), "test.sock");

    var buf: [8192]u8 = undefined;
    const n = control.formatCommandResponse("STATUS", &buf, false);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "\"running\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "\"mesh_ip\":\"10.99.3.4\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "\"alive\":0") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "\"relay\"") == null);

    const Admit = struct {
        fn all(_: *anyopaque, _: [32]u8) bool {
            return true;
        }
    };
    var dummy: u8 = 0;
    var core = try RelayCore.RelayCore.init(allocator, .{ .max_clients = 16, .max_unproven = 4, .max_claims = 16, .max_handshake_sources = 16 }, @as([32]u8, @splat(0x40)), @as([32]u8, @splat(0x41)), .{ .ctx = &dummy, .admits = Admit.all }, 0);
    defer core.deinit();
    core.stats.dropped[@backingInt(RelayCore.DropReason.spoofed_sender)] = 3;
    control.relay_core = &core;
    control.relay_forwarding = "authenticated";
    const m = control.formatCommandResponse("STATUS", &buf, false);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..m], "\"relay\":{\"forwarding\":\"authenticated\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..m], "\"spoofed_sender\":3") != null);
    try std.testing.expect(std.mem.endsWith(u8, buf[0..m], "}}\n"));
}

test "control RELOAD requires the owner and sets the reload flag" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();
    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(0x24)), .{ 10, 99, 3, 4 }, @as([32]u8, @splat(0)), "test.sock");
    var buf: [512]u8 = undefined;

    var n = control.formatCommandResponse("RELOAD", &buf, true);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "not supported") != null);

    var flag = std.atomic.Value(bool).init(false);
    control.reload_flag = &flag;
    n = control.formatCommandResponse("RELOAD", &buf, false);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "unauthorized") != null);
    try std.testing.expect(!flag.load(.acquire));
    n = control.formatCommandResponse("RELOAD\n", &buf, true);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "\"reloading\":true") != null);
    try std.testing.expect(flag.load(.acquire));
}

test "ControlSocket message queue push and pop" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 0), control.getMessageCount());

    const sender = @as([32]u8, @splat(0xaa));
    try std.testing.expect(control.pushMessage(sender, "hello meshguard"));
    try std.testing.expectEqual(@as(usize, 1), control.getMessageCount());

    const popped = control.popMessage();
    try std.testing.expect(popped != null);
    try std.testing.expectEqualSlices(u8, &sender, &popped.?.sender_pubkey);
    try std.testing.expectEqualStrings("hello meshguard", popped.?.data[0..popped.?.len]);
    try std.testing.expectEqual(@as(usize, 0), control.getMessageCount());

    try std.testing.expect(control.popMessage() == null);
}

test "ControlSocket message queue overflow drops oldest" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    var i: usize = 0;
    while (i < MAX_QUEUED_MESSAGES + 5) : (i += 1) {
        var buf: [16]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "msg-{d}", .{i}) catch unreachable;
        _ = control.pushMessage(@as([32]u8, @splat(@intCast(i % 255))), msg);
    }

    try std.testing.expectEqual(MAX_QUEUED_MESSAGES, control.getMessageCount());

    // Oldest 5 dropped (0, 1, 2, 3, 4), so first popped should be msg-5
    const popped = control.popMessage();
    try std.testing.expect(popped != null);
    try std.testing.expectEqualStrings("msg-5", popped.?.data[0..popped.?.len]);
}

test "ControlSocket parsePubkey" {
    // 64-char hex
    const hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const pk1 = parsePubkey(hex);
    try std.testing.expect(pk1 != null);
    try std.testing.expectEqual(@as(u8, 0x01), pk1.?[0]);
    try std.testing.expectEqual(@as(u8, 0xef), pk1.?[31]);

    // Base64 standard (44 chars)
    var b64_buf: [44]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, &pk1.?);
    const pk2 = parsePubkey(b64);
    try std.testing.expect(pk2 != null);
    try std.testing.expectEqualSlices(u8, &pk1.?, &pk2.?);

    // Invalid length / chars
    try std.testing.expect(parsePubkey("short") == null);
    try std.testing.expect(parsePubkey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg") == null);
}

test "ControlSocket handleCommand MSGS and RECV empty" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    var resp_buf: [1024]u8 = undefined;

    const len_msgs = control.handleCommand("MSGS", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..len_msgs], "\"count\":0") != null);

    const len_recv = control.handleCommand("RECV 0", &resp_buf);
    try std.testing.expectEqualStrings("{\"empty\":true}\n", resp_buf[0..len_recv]);
}

test "ControlSocket handleCommand RECV with queued message" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    const sender = @as([32]u8, @splat(0x42));
    _ = control.pushMessage(sender, "hello \"agent\"\nnew line");

    var resp_buf: [1024]u8 = undefined;
    const len = control.handleCommand("RECV", &resp_buf);
    const resp = resp_buf[0..len];

    try std.testing.expect(std.mem.indexOf(u8, resp, "\"ok\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "42424242") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "hello \\\"agent\\\"\\nnew line") != null);
}

test "findJsonStringField ignores nested fields inside string values" {
    const json = "{\"command\":\"curl http://host -d '{\\\"id\\\": 999}'\", \"id\":\"real_task_42\", \"num\":123}";

    const cmd = findJsonStringField(json, "command");
    try std.testing.expect(cmd != null);
    try std.testing.expectEqualStrings("curl http://host -d '{\\\"id\\\": 999}'", cmd.?);

    // Crucial check: top-level id is found, NOT the nested id inside command!
    const id = findJsonStringField(json, "id");
    try std.testing.expect(id != null);
    try std.testing.expectEqualStrings("real_task_42", id.?);

    const num = findJsonStringField(json, "num");
    try std.testing.expect(num != null);
    try std.testing.expectEqualStrings("123", num.?);

    const nonexistent = findJsonStringField(json, "nonexistent");
    try std.testing.expect(nonexistent == null);
}

test "unescapeJsonString decodes escapes correctly" {
    const raw = "hello\\nworld\\r\\t\\\"test\\\\";
    var buf: [64]u8 = undefined;
    const len = unescapeJsonString(raw, &buf);
    try std.testing.expectEqualStrings("hello\nworld\r\t\"test\\", buf[0..len]);
}

test "ControlSocket handleSend falls back to public_endpoint" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    const peer_pk = @as([32]u8, @splat(0x77));
    const peer_wg = @as([32]u8, @splat(0x88));
    const pub_ep = messages.Endpoint.initV4(.{ 192, 168, 1, 50 }, 51820);

    try membership.upsert(.{
        .pubkey = peer_pk,
        .name = "",
        .state = .alive,
        .gossip_endpoint = null, // gossip endpoint is null!
        .public_endpoint = pub_ep, // but public endpoint is known!
        .wg_pubkey = peer_wg,
        .mesh_ip = .{ 10, 99, 0, 77 },
        .mesh_ip6 = @splat(0),
        .wg_port = 51830,
        .lamport = 1,
        .last_seen_ns = 1,
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = false,
    });

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    const DummySender = struct {
        sent: bool = false,
        sent_to: ?messages.Endpoint = null,

        fn send(ctx_ptr: *anyopaque, data: []const u8, ep: messages.Endpoint) bool {
            _ = data;
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.sent = true;
            self.sent_to = ep;
            return true;
        }
    };

    var dummy = DummySender{};
    control.setSendHandler(&dummy, DummySender.send);

    var resp_buf: [512]u8 = undefined;
    const pk_hex = std.fmt.bytesToHex(peer_pk, .lower);
    var cmd_buf: [128]u8 = undefined;
    const cmd = std.fmt.bufPrint(&cmd_buf, "SEND {s} test-payload", .{&pk_hex}) catch unreachable;

    const len = control.handleCommand(cmd, &resp_buf);
    const resp = resp_buf[0..len];

    // Must succeed (fallback to public_endpoint), not fail with "peer gossip endpoint not known"
    try std.testing.expectEqualStrings("{\"ok\":true}\n", resp);
    try std.testing.expect(dummy.sent);
    try std.testing.expectEqual(pub_ep.port, dummy.sent_to.?.port);
}

test "explicit invalid listener paths fail before default resolution" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();
    for ([_][]const u8{ "", " \t", "candidate\x00.sock" }) |path| {
        try std.testing.expectError(error.InvalidControlPath, ControlSocket.init(
            allocator,
            &membership,
            @as([32]u8, @splat(1)),
            .{ 10, 99, 0, 1 },
            @as([32]u8, @splat(2)),
            path,
        ));
    }
    const resolved = try resolveListenPath(allocator, "candidate.sock");
    try std.testing.expectEqualStrings("candidate.sock", resolved.path);
    try std.testing.expect(!resolved.owned);
}

test "drained app channels release capacity without evicting other queued messages" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();
    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(1)), .{ 10, 99, 0, 1 }, @as([32]u8, @splat(2)), "dummy.sock");
    defer control.deinit(allocator);
    const sender = @as([32]u8, @splat(3));
    try std.testing.expect(!control.pushMessage(sender, "MGAPP1 example-v1 "));
    try std.testing.expect(!control.pushAppMessage(sender, "example-v1", ""));
    try std.testing.expectEqual(@as(usize, 0), control.getMessageCount());
    for (0..MAX_APP_CHANNELS) |i| {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "channel-{d}", .{i});
        try std.testing.expect(control.pushAppMessage(sender, name, "retained"));
    }
    try std.testing.expect(!control.pushAppMessage(sender, "overflow", "full"));
    _ = control.popAppMessage("channel-0").?;
    for (0..MAX_APP_CHANNELS * 2) |i| {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "replacement-{d}", .{i});
        try std.testing.expect(control.pushAppMessage(sender, name, "new"));
        const msg = control.popAppMessage(name).?;
        try std.testing.expectEqualStrings("new", msg.data[0..msg.len]);
        try std.testing.expect(control.popAppMessage(name) == null);
    }
    for (1..MAX_APP_CHANNELS) |i| {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "channel-{d}", .{i});
        const msg = control.popAppMessage(name).?;
        try std.testing.expectEqualStrings("retained", msg.data[0..msg.len]);
    }
}

test "APPINFO reports honest framed maxPayload" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    var resp_buf: [256]u8 = undefined;
    const len = control.handleCommand("APPINFO", &resp_buf);
    try std.testing.expectEqualStrings("{\"protocol\":1,\"maxPayload\":952,\"transfers\":1}\n", resp_buf[0..len]);
}

test "legacy RECV never sees MGAPP1 frames and APPRECV never sees legacy" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    const sender = @as([32]u8, @splat(0x11));
    try std.testing.expect(control.pushMessage(sender, "legacy-hello"));
    try std.testing.expect(control.pushMessage(sender, "MGAPP1 example-v1 room-hello"));

    try std.testing.expectEqual(@as(usize, 1), control.getMessageCount());
    try std.testing.expectEqual(@as(usize, 1), control.getAppMessageCount("example-v1"));

    var resp_buf: [1024]u8 = undefined;
    const recv_len = control.handleCommand("RECV", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..recv_len], "legacy-hello") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..recv_len], "MGAPP1") == null);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..recv_len], "room-hello") == null);

    const recv_empty = control.handleCommand("RECV", &resp_buf);
    try std.testing.expectEqualStrings("{\"empty\":true}\n", resp_buf[0..recv_empty]);

    const app_len = control.handleCommand("APPRECV example-v1", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..app_len], "room-hello") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..app_len], "legacy-hello") == null);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..app_len], "MGAPP1") == null);

    const app_empty = control.handleCommand("APPRECV example-v1", &resp_buf);
    try std.testing.expectEqualStrings("{\"empty\":true}\n", resp_buf[0..app_empty]);

    const msgs_len = control.handleCommand("MSGS", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..msgs_len], "\"count\":0") != null);
}

test "application channels A and B are isolated" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    const sender = @as([32]u8, @splat(0x22));
    try std.testing.expect(control.pushMessage(sender, "MGAPP1 chan-a alpha"));
    try std.testing.expect(control.pushMessage(sender, "MGAPP1 chan-b beta"));

    var resp_buf: [1024]u8 = undefined;
    const a_len = control.handleCommand("APPRECV chan-a", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..a_len], "alpha") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..a_len], "beta") == null);

    try std.testing.expectEqual(@as(usize, 0), control.getAppMessageCount("chan-a"));
    try std.testing.expectEqual(@as(usize, 1), control.getAppMessageCount("chan-b"));

    const b_len = control.handleCommand("APPRECV chan-b", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..b_len], "beta") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..b_len], "alpha") == null);
}

test "application queue overflow drops oldest on that channel only" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    const sender_a = @as([32]u8, @splat(0x33));
    const sender_b = @as([32]u8, @splat(0x44));
    try std.testing.expect(control.pushMessage(sender_b, "MGAPP1 chan-b keep-me"));
    try std.testing.expect(control.pushMessage(sender_a, "legacy-keep"));

    var i: usize = 0;
    while (i < MAX_APP_QUEUED_MESSAGES + 5) : (i += 1) {
        var frame_buf: [64]u8 = undefined;
        const frame = std.fmt.bufPrint(&frame_buf, "MGAPP1 chan-a msg-{d}", .{i}) catch unreachable;
        try std.testing.expect(control.pushMessage(sender_a, frame));
    }

    try std.testing.expectEqual(MAX_APP_QUEUED_MESSAGES, control.getAppMessageCount("chan-a"));
    try std.testing.expectEqual(@as(usize, 1), control.getAppMessageCount("chan-b"));
    try std.testing.expectEqual(@as(usize, 1), control.getMessageCount());

    var resp_buf: [1024]u8 = undefined;
    const first = control.handleCommand("APPRECV chan-a", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..first], "msg-5") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..first], "msg-0") == null);

    const other = control.handleCommand("APPRECV chan-b", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..other], "keep-me") != null);

    const legacy = control.handleCommand("RECV", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..legacy], "legacy-keep") != null);
}

test "invalid channel names are rejected by IPC and demux" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(2)),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    const sender = @as([32]u8, @splat(0x55));
    try std.testing.expect(!control.pushMessage(sender, "MGAPP1 BAD payload"));
    try std.testing.expect(!control.pushMessage(sender, "MGAPP1 has/slash payload"));
    try std.testing.expectEqual(@as(usize, 0), control.getMessageCount());

    var resp_buf: [512]u8 = undefined;
    const recv_bad = control.handleCommand("APPRECV BAD", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..recv_bad], "invalid channel name") != null);

    const send_bad = control.handleCommand("APPSEND " ++ @as([64]u8, @splat('1')) ++ " BAD hello", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..send_bad], "invalid channel name") != null);
}

test "oversize and malformed MGAPP1 frames are rejected without truncate" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @splat(1),
        .{ 10, 99, 0, 1 },
        @splat(2),
        "dummy.sock",
    );
    defer control.deinit(allocator);

    const sender: [32]u8 = @splat(0x66);
    try std.testing.expect(!control.pushMessage(sender, "MGAPP1 "));
    try std.testing.expect(!control.pushMessage(sender, "MGAPP1 example-v1"));
    try std.testing.expect(!control.pushMessage(sender, "MGAPP1  payload"));
    try std.testing.expect(!control.pushMessage(sender, "MGAPP1 example-v1 \xff"));
    try std.testing.expect(!control.pushMessage(sender, "MGAPP1 example-v1 " ++ @as([app_channel.MAX_APP_PAYLOAD + 1]u8, @splat('x'))));
    try std.testing.expect(!control.pushAppMessage(sender, "example-v1", "\xff"));
    try std.testing.expect(!control.pushAppMessage(sender, "example-v1", &@as([app_channel.MAX_APP_PAYLOAD + 1]u8, @splat('x'))));

    var oversize: [MAX_MESSAGE_PAYLOAD + 32]u8 = undefined;
    const prefix = "MGAPP1 example-v1 ";
    @memcpy(oversize[0..prefix.len], prefix);
    @memset(oversize[prefix.len..], 'x');
    try std.testing.expect(!control.pushMessage(sender, &oversize));
    try std.testing.expectEqual(@as(usize, 0), control.getAppMessageCount("example-v1"));
    try std.testing.expectEqual(@as(usize, 0), control.getMessageCount());

    // Unframed oversize still truncates onto the legacy queue (preserved behavior).
    var legacy_big: [MAX_MESSAGE_PAYLOAD + 8]u8 = undefined;
    @memset(&legacy_big, 'y');
    try std.testing.expect(control.pushMessage(sender, &legacy_big));
    const popped = control.popMessage();
    try std.testing.expect(popped != null);
    try std.testing.expectEqual(MAX_MESSAGE_PAYLOAD, popped.?.len);
}

test "APPSEND frames plaintext before the 0x50 encrypt path" {
    const allocator = std.testing.allocator;
    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();

    const peer_pk = @as([32]u8, @splat(0x77));
    const peer_wg = @as([32]u8, @splat(0x88));
    const our_wg = @as([32]u8, @splat(2));
    const pub_ep = messages.Endpoint.initV4(.{ 192, 168, 1, 50 }, 51820);

    try membership.upsert(.{
        .pubkey = peer_pk,
        .name = "",
        .state = .alive,
        .gossip_endpoint = null,
        .public_endpoint = pub_ep,
        .wg_pubkey = peer_wg,
        .mesh_ip = .{ 10, 99, 0, 77 },
        .mesh_ip6 = @splat(0),
        .wg_port = 51830,
        .lamport = 1,
        .last_seen_ns = 1,
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = false,
    });

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(1)),
        .{ 10, 99, 0, 1 },
        our_wg,
        "dummy.sock",
    );
    defer control.deinit(allocator);

    const DummySender = struct {
        sent: bool = false,
        packet: [2048]u8 = undefined,
        packet_len: usize = 0,

        fn send(ctx_ptr: *anyopaque, data: []const u8, ep: messages.Endpoint) bool {
            _ = ep;
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.sent = true;
            const n = @min(data.len, self.packet.len);
            @memcpy(self.packet[0..n], data[0..n]);
            self.packet_len = n;
            return true;
        }
    };

    var dummy = DummySender{};
    control.setSendHandler(&dummy, DummySender.send);

    var resp_buf: [512]u8 = undefined;
    const pk_hex = std.fmt.bytesToHex(peer_pk, .lower);
    var cmd_buf: [256]u8 = undefined;
    const cmd = std.fmt.bufPrint(&cmd_buf, "APPSEND {s} example-v1   hello rooms \t \n", .{&pk_hex}) catch unreachable;
    const len = control.handleCommand(cmd, &resp_buf);
    try std.testing.expectEqualStrings("{\"ok\":true}\n", resp_buf[0..len]);
    try std.testing.expect(dummy.sent);
    try std.testing.expect(dummy.packet_len > 93);
    try std.testing.expectEqual(@as(u8, 0x50), dummy.packet[0]);

    const pkt = dummy.packet[0..dummy.packet_len];
    const payload_len = pkt.len - 77 - 16;
    const ciphertext = pkt[77..][0..payload_len];
    const tag: [16]u8 = pkt[77 + payload_len ..][0..16].*;
    const nonce: [12]u8 = pkt[65..77].*;
    const sender_pubkey = pkt[33..65];

    const shared = X25519.scalarmult(our_wg, peer_wg) catch unreachable;
    const key_result = crypto.kdf2(shared, "meshguard-app-v1");
    var plaintext: [1024]u8 = undefined;
    ChaCha20Poly1305.decrypt(
        plaintext[0..payload_len],
        ciphertext,
        tag,
        sender_pubkey,
        nonce,
        key_result.key,
    ) catch unreachable;
    try std.testing.expectEqualStrings("MGAPP1 example-v1   hello rooms \t ", plaintext[0..payload_len]);

    try std.testing.expect(control.pushMessage(peer_pk, plaintext[0..payload_len]));
    try std.testing.expectEqual(@as(usize, 0), control.getMessageCount());
    const app_len = control.handleCommand("APPRECV example-v1", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..app_len], "hello rooms") != null);
    const legacy_empty = control.handleCommand("RECV", &resp_buf);
    try std.testing.expectEqualStrings("{\"empty\":true}\n", resp_buf[0..legacy_empty]);
}

test "XFER commands move a verified file between two control sockets over sealed 0x50 datagrams" {
    const allocator = std.testing.allocator;
    const a_wg_private = @as([32]u8, @splat(0x11));
    const b_wg_private = @as([32]u8, @splat(0x22));
    const a_key = @as([32]u8, @splat(0xa1));
    const b_key = @as([32]u8, @splat(0xb2));
    const a_wg = X25519.recoverPublicKey(a_wg_private);
    const b_wg = X25519.recoverPublicKey(b_wg_private);

    var a_members = Membership.MembershipTable.init(allocator, 10);
    defer a_members.deinit();
    var b_members = Membership.MembershipTable.init(allocator, 10);
    defer b_members.deinit();
    const peer = struct {
        fn entry(pubkey: [32]u8, wg: [32]u8) Membership.Peer {
            return .{ .pubkey = pubkey, .name = "", .state = .alive, .gossip_endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 1), .public_endpoint = null, .wg_pubkey = wg, .mesh_ip = .{ 10, 99, 0, 2 }, .mesh_ip6 = @splat(0), .wg_port = 51830, .lamport = 1, .last_seen_ns = 1, .suspected_at_ns = null, .last_rtt_ns = null, .handshake_complete = false };
        }
    };
    try a_members.upsert(peer.entry(b_key, b_wg));
    try b_members.upsert(peer.entry(a_key, a_wg));

    var a = try ControlSocket.init(allocator, &a_members, a_key, .{ 10, 99, 0, 1 }, a_wg_private, "a.sock");
    defer a.deinit(allocator);
    var b = try ControlSocket.init(allocator, &b_members, b_key, .{ 10, 99, 0, 2 }, b_wg_private, "b.sock");
    defer b.deinit(allocator);

    // Queue sealed packets like a UDP socket, then deliver them as wgOnAppMessage would.
    const Wire = struct {
        other: *ControlSocket,
        other_private: [32]u8,
        self_wg: [32]u8,
        queue: std.ArrayList([1200]u8) = .empty,
        lens: std.ArrayList(usize) = .empty,
        fn send(ctx: *anyopaque, data: []const u8, ep: messages.Endpoint) bool {
            _ = ep;
            const w: *@This() = @ptrCast(@alignCast(ctx));
            var packet: [1200]u8 = undefined;
            @memcpy(packet[0..data.len], data);
            w.queue.append(std.testing.allocator, packet) catch return false;
            w.lens.append(std.testing.allocator, data.len) catch return false;
            return true;
        }
        fn deliver(w: *@This()) void {
            while (w.queue.items.len > 0) {
                const data = w.queue.orderedRemove(0);
                const n = w.lens.orderedRemove(0);
                const payload_len = n - 77 - 16;
                const shared = X25519.scalarmult(w.other_private, w.self_wg) catch return;
                var plain: [1024]u8 = undefined;
                ChaCha20Poly1305.decrypt(plain[0..payload_len], data[77..][0..payload_len], data[77 + payload_len ..][0..16].*, data[33..65], data[65..77].*, crypto.kdf2(shared, "meshguard-app-v1").key) catch return;
                var sender: [32]u8 = undefined;
                @memcpy(&sender, data[33..65]);
                _ = w.other.pushMessage(sender, plain[0..payload_len]);
            }
        }
        fn deinit(w: *@This()) void {
            w.queue.deinit(std.testing.allocator);
            w.lens.deinit(std.testing.allocator);
        }
    };
    var a_wire = Wire{ .other = &b, .other_private = b_wg_private, .self_wg = a_wg };
    defer a_wire.deinit();
    var b_wire = Wire{ .other = &a, .other_private = a_wg_private, .self_wg = b_wg };
    defer b_wire.deinit();
    a.setSendHandler(&a_wire, Wire.send);
    b.setSendHandler(&b_wire, Wire.send);

    var resp: [MAX_RESPONSE_LINE]u8 = undefined;
    var cmd: [MAX_COMMAND_LINE]u8 = undefined;
    // Non-owner Unix clients cannot touch transfers (the socket itself is world-writable).
    try std.testing.expect(std.mem.indexOf(u8, resp[0..b.formatCommandResponse("XFERLISTEN shots 1000000", &resp, false)], "unauthorized") != null);
    try std.testing.expectEqualStrings("{\"ok\":true}\n", resp[0..b.handleCommand("XFERLISTEN shots 1000000", &resp)]);

    var file: [5000]u8 = undefined;
    for (&file, 0..) |*byte, i| byte.* = @truncate(i * 7);
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&file, &sha, .{});
    const b_hex = std.fmt.bytesToHex(b_key, .lower);
    const sha_hex = std.fmt.bytesToHex(sha, .lower);
    var len = a.handleCommand(try std.fmt.bufPrint(&cmd, "XFEROFFER {s} shots {d} {s} bWV0YQ==", .{ &b_hex, file.len, &sha_hex }), &resp);
    const id_start = std.mem.indexOf(u8, resp[0..len], "\"id\":\"").? + 6;
    const id = resp[id_start..][0..32].*;

    var b64: [8000]u8 = undefined;
    const encoded = std.base64.standard.Encoder.encode(&b64, &file);
    len = a.handleCommand(try std.fmt.bufPrint(&cmd, "XFERPUT {s} 0 {s}", .{ &id, encoded }), &resp);
    try std.testing.expectEqualStrings("{\"ok\":true,\"staged\":5000}\n", resp[0..len]);
    len = a.handleCommand(try std.fmt.bufPrint(&cmd, "XFERSTART {s}", .{&id}), &resp);
    try std.testing.expectEqualStrings("{\"ok\":true}\n", resp[0..len]);
    for (0..50) |_| {
        a_wire.deliver();
        b_wire.deliver();
        a.tickTransfers();
        b.tickTransfers();
    }
    len = a.handleCommand(try std.fmt.bufPrint(&cmd, "XFERSTATUS {s}", .{&id}), &resp);
    try std.testing.expect(std.mem.indexOf(u8, resp[0..len], "\"state\":\"delivered\"") != null);

    len = b.handleCommand("XFERRECV shots", &resp);
    try std.testing.expect(std.mem.indexOf(u8, resp[0..len], &sha_hex) != null);
    try std.testing.expect(std.mem.indexOf(u8, resp[0..len], "\"meta\":\"bWV0YQ==\"") != null);
    len = b.handleCommand(try std.fmt.bufPrint(&cmd, "XFERGET {s} 0 49152", .{&id}), &resp);
    const data_start = std.mem.indexOf(u8, resp[0..len], "\"data\":\"").? + 8;
    const data_end = std.mem.indexOfScalarPos(u8, resp[0..len], data_start, '"').?;
    var got: [5000]u8 = undefined;
    const got_len = try std.base64.standard.Decoder.calcSizeForSlice(resp[data_start..data_end]);
    try std.testing.expectEqual(got.len, got_len);
    try std.base64.standard.Decoder.decode(&got, resp[data_start..data_end]);
    try std.testing.expectEqualSlices(u8, &file, &got);
    len = b.handleCommand(try std.fmt.bufPrint(&cmd, "XFERDONE {s}", .{&id}), &resp);
    try std.testing.expectEqualStrings("{\"ok\":true}\n", resp[0..len]);
    try std.testing.expectEqualStrings("{\"empty\":true}\n", resp[0..b.handleCommand("XFERRECV shots", &resp)]);
    // Transfer frames never reach application or legacy queues.
    try std.testing.expectEqual(@as(usize, 0), b.getMessageCount());
    try std.testing.expectEqualStrings("{\"empty\":true}\n", resp[0..b.handleCommand("APPRECV shots", &resp)]);
}

test "P0-4 parsePubkey rejects unpadded 44-char and short-padded Base64 without buffer overflow" {
    // 44 unpadded Base64 chars decode to 33 bytes (1-byte stack overflow pre-fix!).
    const unpadded_std = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    try std.testing.expectEqual(@as(usize, 44), unpadded_std.len);
    try std.testing.expect(parsePubkey(unpadded_std) == null);

    // 44 unpadded URL-safe Base64 chars also decode to 33 bytes.
    const unpadded_url = "--------------------------------------------";
    try std.testing.expectEqual(@as(usize, 44), unpadded_url.len);
    try std.testing.expect(parsePubkey(unpadded_url) == null);

    // 44 double-padded Base64 chars decode to only 31 bytes (would leave byte 31 uninitialized).
    const short_padded = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    try std.testing.expectEqual(@as(usize, 44), short_padded.len);
    try std.testing.expect(parsePubkey(short_padded) == null);

    // 43 chars ending in '=' is invalid for both padded and unpadded decoders.
    const bad_43 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    try std.testing.expectEqual(@as(usize, 43), bad_43.len);
    try std.testing.expect(parsePubkey(bad_43) == null);

    // Valid 32-byte key still parses across standard, url_safe_no_pad, and url_safe.
    var raw: [32]u8 = undefined;
    for (&raw, 0..) |*byte, idx| byte.* = @intCast(idx * 7 + 3);
    var std_buf: [44]u8 = undefined;
    const std_b64 = std.base64.standard.Encoder.encode(&std_buf, &raw);
    try std.testing.expectEqualSlices(u8, &raw, &parsePubkey(std_b64).?);

    var url_nopad_buf: [43]u8 = undefined;
    const url_nopad = std.base64.url_safe_no_pad.Encoder.encode(&url_nopad_buf, &raw);
    try std.testing.expectEqualSlices(u8, &raw, &parsePubkey(url_nopad).?);

    var url_pad_buf: [44]u8 = undefined;
    const url_pad = std.base64.url_safe.Encoder.encode(&url_pad_buf, &raw);
    try std.testing.expectEqualSlices(u8, &raw, &parsePubkey(url_pad).?);
}

test "R-2 ControlSocket getPollFd, throttled empty poll, and pollNow work cleanly" {
    if (comptime is_windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const dir_path = try std.fmt.allocPrint(allocator, "/tmp/mg-ctrl-r2-{s}", .{temp.sub_path});
    defer allocator.free(dir_path);
    var sock_dir = try std.Io.Dir.cwd().createDirPathOpen(zio(), dir_path, .{});
    defer {
        sock_dir.close(zio());
        std.Io.Dir.cwd().deleteTree(zio(), dir_path) catch {};
    }
    const path = try std.fmt.allocPrint(allocator, "{s}/control.sock", .{dir_path});
    defer allocator.free(path);

    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();
    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(1)), .{ 10, 99, 0, 1 }, @as([32]u8, @splat(2)), path);
    defer control.deinit(allocator);
    try std.testing.expectEqual(@as(posix.fd_t, -1), control.getPollFd());

    try control.listen();
    try std.testing.expect(control.getPollFd() >= 0);

    // First empty poll arms throttle; second immediate poll skips accept().
    try std.testing.expect(!control.poll());
    try std.testing.expect(control.last_empty_poll_ns != 0);
    try std.testing.expect(!control.poll());
    try std.testing.expectEqual(@as(u8, 1), control.poll_skips);

    // Connect a client and send STATUS; pollNow() services it immediately even within throttle window.
    const addr = try initUnixSocketAddress(path);
    const client = try linuxSocket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    defer closeSocket(client);
    try std.testing.expectEqual(@as(c_int, 0), std.c.connect(client, @ptrCast(&addr.addr), addr.len));
    writeSocket(client, "STATUS\n");

    try std.testing.expect(control.pollNow());
    try std.testing.expectEqual(@as(i128, 0), control.last_empty_poll_ns);
    try std.testing.expectEqual(@as(u8, 0), control.poll_skips);

    var resp_buf: [512]u8 = undefined;
    const n = try readUnixLine(client, &resp_buf, 1000);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..n], "\"running\":true") != null);
}

test "P0-8 Unix non-blocking client table resists slowloris idle clients without starving owner" {
    if (comptime is_windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const dir_path = try std.fmt.allocPrint(allocator, "/tmp/mg-ctrl-p08-{s}", .{temp.sub_path});
    defer allocator.free(dir_path);
    var sock_dir = try std.Io.Dir.cwd().createDirPathOpen(zio(), dir_path, .{});
    defer {
        sock_dir.close(zio());
        std.Io.Dir.cwd().deleteTree(zio(), dir_path) catch {};
    }
    const path = try std.fmt.allocPrint(allocator, "{s}/control.sock", .{dir_path});
    defer allocator.free(path);

    var membership = Membership.MembershipTable.init(allocator, 10);
    defer membership.deinit();
    var control = try ControlSocket.init(allocator, &membership, @as([32]u8, @splat(1)), .{ 10, 99, 0, 1 }, @as([32]u8, @splat(2)), path);
    defer control.deinit(allocator);
    try control.listen();

    const addr = try initUnixSocketAddress(path);

    // Open 10 idle clients that send 0 bytes (slowloris attack).
    var idle_fds: [10]posix.socket_t = undefined;
    for (&idle_fds) |*fd| {
        fd.* = try linuxSocket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
        try std.testing.expectEqual(@as(c_int, 0), std.c.connect(fd.*, @ptrCast(&addr.addr), addr.len));
    }
    defer for (idle_fds) |fd| closeSocket(fd);

    // Open 1 partial-line client sending only the first half of "STATUS\n".
    const partial_fd = try linuxSocket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    defer closeSocket(partial_fd);
    try std.testing.expectEqual(@as(c_int, 0), std.c.connect(partial_fd, @ptrCast(&addr.addr), addr.len));
    writeSocket(partial_fd, "STAT");

    // Repeated pollNow() calls must NEVER block (< 20 ms each).
    for (0..5) |_| {
        const t0 = nowMonotonicNs();
        _ = control.pollNow();
        const elapsed_ms = @divTrunc(nowMonotonicNs() - t0, std.time.ns_per_ms);
        try std.testing.expect(elapsed_ms < 20);
    }
    try std.testing.expectEqual(@as(usize, 11), control.unix_active_clients);

    // Idle clients must not cause getPollFd() to busy-spin.
    var pfd = [_]posix.pollfd{.{ .fd = control.getPollFd(), .events = posix.POLL.IN, .revents = 0 }};
    const idle_ready = try posix.poll(&pfd, 0);
    try std.testing.expectEqual(@as(usize, 0), idle_ready);

    // Legitimate owner client sending STATUS\n must succeed immediately without starvation.
    const legit_fd = try linuxSocket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    defer closeSocket(legit_fd);
    try std.testing.expectEqual(@as(c_int, 0), std.c.connect(legit_fd, @ptrCast(&addr.addr), addr.len));
    writeSocket(legit_fd, "STATUS\n");

    pfd[0].revents = 0;
    try std.testing.expect((try posix.poll(&pfd, 50)) >= 1);
    const t_legit = nowMonotonicNs();
    try std.testing.expect(control.pollNow());
    try std.testing.expect(@divTrunc(nowMonotonicNs() - t_legit, std.time.ns_per_ms) < 20);

    var resp_buf: [512]u8 = undefined;
    const n_legit = try readUnixLine(legit_fd, &resp_buf, 500);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..n_legit], "\"running\":true") != null);

    // Finish the partial-line client; getPollFd() must wake on the client socket too!
    writeSocket(partial_fd, "US\n");
    pfd[0].revents = 0;
    try std.testing.expect((try posix.poll(&pfd, 50)) >= 1);
    const t_partial = nowMonotonicNs();
    try std.testing.expect(control.pollNow());
    try std.testing.expect(@divTrunc(nowMonotonicNs() - t_partial, std.time.ns_per_ms) < 20);

    const n_partial = try readUnixLine(partial_fd, &resp_buf, 500);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..n_partial], "\"running\":true") != null);
    try std.testing.expectEqual(@as(usize, 10), control.unix_active_clients);

    // Expire the 10 idle clients and verify tickTransfers() reaps every one of them.
    const past_ns = nowMonotonicNs() - 1;
    for (&control.unix_clients) |*slot| {
        if (slot.state != .empty) slot.deadline_ns = past_ns;
    }
    control.tickTransfers();
    try std.testing.expectEqual(@as(usize, 0), control.unix_active_clients);

    // Oversize line without newline for a non-owner must be closed cleanly without crashing.
    const oversize_fd = try linuxSocket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    defer closeSocket(oversize_fd);
    try std.testing.expectEqual(@as(c_int, 0), std.c.connect(oversize_fd, @ptrCast(&addr.addr), addr.len));
    // First park the client with 0 bytes, mark it non-owner, then send > NON_OWNER_MAX_LINE bytes.
    try std.testing.expect(control.pollNow());
    try std.testing.expectEqual(@as(usize, 1), control.unix_active_clients);
    for (&control.unix_clients) |*slot| {
        if (slot.state != .empty) slot.owner_authorized = false;
    }
    const junk = @as([NON_OWNER_MAX_LINE + 32]u8, @splat('A'));
    writeSocket(oversize_fd, &junk);
    try std.testing.expect(control.pollNow());
    try std.testing.expectEqual(@as(usize, 0), control.unix_active_clients);
}

test "P0-8 Unix per-UID and total non-owner caps protect daemon owner slots" {
    if (comptime is_windows) return error.SkipZigTest;
    var slots: [MAX_UNIX_CLIENTS]UnixClient = @splat(.{});

    // Single non-owner UID 1001 can occupy at most MAX_UNIX_NON_OWNER_PER_UID slots.
    for (0..MAX_UNIX_NON_OWNER_PER_UID) |i| {
        const idx = ControlSocket.selectUnixClientSlot(&slots, 1001, false) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(i, idx);
        slots[idx].state = .reading;
        slots[idx].uid = 1001;
        slots[idx].owner_authorized = false;
    }
    try std.testing.expect(ControlSocket.selectUnixClientSlot(&slots, 1001, false) == null);

    // Fill the remaining non-owner quota across distinct non-owner UIDs up to MAX_UNIX_NON_OWNER_TOTAL.
    var uid: std.c.uid_t = 1002;
    var total_non_owner: usize = MAX_UNIX_NON_OWNER_PER_UID;
    while (total_non_owner < MAX_UNIX_NON_OWNER_TOTAL) : (uid += 1) {
        var k: usize = 0;
        while (k < MAX_UNIX_NON_OWNER_PER_UID and total_non_owner < MAX_UNIX_NON_OWNER_TOTAL) : ({
            k += 1;
            total_non_owner += 1;
        }) {
            const idx = ControlSocket.selectUnixClientSlot(&slots, uid, false) orelse return error.TestUnexpectedResult;
            slots[idx].state = .reading;
            slots[idx].uid = uid;
            slots[idx].owner_authorized = false;
        }
    }
    // A brand-new non-owner UID must be refused once MAX_UNIX_NON_OWNER_TOTAL is reached.
    try std.testing.expect(ControlSocket.selectUnixClientSlot(&slots, 9999, false) == null);

    // Daemon owner / root must STILL get reserved slots without starvation.
    const owner_idx = ControlSocket.selectUnixClientSlot(&slots, 0, true);
    try std.testing.expect(owner_idx != null);
    try std.testing.expectEqual(MAX_UNIX_NON_OWNER_TOTAL, owner_idx.?);
}

test "P0-7 Windows named pipe enforces explicit protected DACL and concurrent multi-client safety" {
    if (comptime !is_windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try std.fmt.allocPrint(allocator, "\\\\.\\pipe\\meshguard-p07-{s}", .{temp.sub_path});
    defer allocator.free(path);

    var membership = Membership.MembershipTable.init(allocator, 5000);
    defer membership.deinit();

    const Admit = struct {
        fn all(_: *anyopaque, _: [32]u8) bool {
            return true;
        }
    };
    var dummy_admit: u8 = 0;
    var core = try RelayCore.RelayCore.init(
        allocator,
        .{ .max_clients = 16, .max_unproven = 4, .max_claims = 16, .max_handshake_sources = 16 },
        @as([32]u8, @splat(0x40)),
        @as([32]u8, @splat(0x41)),
        .{ .ctx = &dummy_admit, .admits = Admit.all },
        0,
    );
    defer core.deinit();

    var control = try ControlSocket.init(
        allocator,
        &membership,
        @as([32]u8, @splat(0x11)),
        .{ 10, 99, 0, 1 },
        @as([32]u8, @splat(0x22)),
        path,
    );
    defer control.deinit(allocator);

    var running = std.atomic.Value(bool).init(true);
    var reload = std.atomic.Value(bool).init(false);
    control.setStopFlag(&running);
    control.reload_flag = &reload;
    control.relay_core = &core;
    control.relay_forwarding = "authenticated";

    const CountingSender = struct {
        count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        fn send(ctx_ptr: *anyopaque, data: []const u8, ep: messages.Endpoint) bool {
            _ = data;
            _ = ep;
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            _ = self.count.fetchAdd(1, .monotonic);
            return true;
        }
    };
    var sender = CountingSender{};
    control.setSendHandler(&sender, CountingSender.send);

    try control.listen();
    _ = control.poll();

    // 1. Inspect the live kernel DACL on the created named pipe handle.
    const pipe_handle = control.server.?;
    var needed: win.DWORD = 0;
    _ = win.GetKernelObjectSecurity(pipe_handle, win.DACL_SECURITY_INFORMATION, null, 0, &needed);
    try std.testing.expect(needed > 0 and needed <= 4096);
    var sd_buf: [4096]u8 align(8) = undefined;
    try std.testing.expect(win.GetKernelObjectSecurity(
        pipe_handle,
        win.DACL_SECURITY_INFORMATION,
        @ptrCast(&sd_buf),
        needed,
        &needed,
    ) != win.FALSE);

    var sddl_wptr: ?[*]u16 = null;
    try std.testing.expect(win.ConvertSecurityDescriptorToStringSecurityDescriptorW(
        @ptrCast(&sd_buf),
        win.SDDL_REVISION_1,
        win.DACL_SECURITY_INFORMATION,
        &sddl_wptr,
        null,
    ) != win.FALSE);
    try std.testing.expect(sddl_wptr != null);
    defer _ = win.LocalFree(@ptrCast(sddl_wptr.?));

    const sddl_w = sddl_wptr.?;
    var sddl_wlen: usize = 0;
    while (sddl_wlen < 1024 and sddl_w[sddl_wlen] != 0) : (sddl_wlen += 1) {}
    var sddl_utf8: [1024]u8 = undefined;
    const sddl_n = try std.unicode.utf16LeToUtf8(&sddl_utf8, sddl_w[0..sddl_wlen]);
    const sddl = sddl_utf8[0..sddl_n];

    // Must be a protected DACL allowing SYSTEM and Builtin Administrators, and
    // NEVER Everyone (WD), Authenticated Users (AU), Builtin Users (BU), or Anonymous (AN).
    try std.testing.expect(std.mem.startsWith(u8, sddl, "D:P"));
    try std.testing.expect(std.mem.indexOf(u8, sddl, ";;;SY)") != null);
    try std.testing.expect(std.mem.indexOf(u8, sddl, ";;;BA)") != null);
    try std.testing.expect(std.mem.indexOf(u8, sddl, ";;;WD)") == null);
    try std.testing.expect(std.mem.indexOf(u8, sddl, ";;;AU)") == null);
    try std.testing.expect(std.mem.indexOf(u8, sddl, ";;;BU)") == null);
    try std.testing.expect(std.mem.indexOf(u8, sddl, ";;;AN)") == null);

    // 2. Concurrent multi-client named-pipe stress while mutating membership (rehashes) & relay_core.
    const static_peer_pk = @as([32]u8, @splat(0x7a));
    const static_peer_wg = X25519.recoverPublicKey(@as([32]u8, @splat(0x55)));
    try membership.upsert(.{
        .pubkey = static_peer_pk,
        .name = "",
        .state = .alive,
        .gossip_endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, 51821),
        .public_endpoint = null,
        .wg_pubkey = static_peer_wg,
        .mesh_ip = .{ 10, 99, 0, 9 },
        .mesh_ip6 = @splat(0),
        .wg_port = 51830,
        .lamport = 1,
        .last_seen_ns = 1,
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = false,
    });

    const WorkerCtx = struct {
        pipe_path: []const u8,
        send_cmd: []const u8,
        failures: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        completed: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

        fn run(ctx: *@This()) void {
            var resp: [16384]u8 = undefined;
            const cmds = [_][]const u8{ "STATUS", "PEERS", "APPINFO", "MSGS", ctx.send_cmd };
            for (0..15) |i| {
                const cmd = cmds[i % cmds.len];
                const n = requestWindows(ctx.pipe_path, cmd, &resp) catch {
                    _ = ctx.failures.fetchAdd(1, .monotonic);
                    continue;
                };
                const slice = resp[0..n];
                const ok = switch (i % cmds.len) {
                    0 => std.mem.indexOf(u8, slice, "\"running\":true") != null and
                        std.mem.indexOf(u8, slice, "\"forwarding\":\"authenticated\"") != null,
                    1 => slice.len >= 3 and slice[0] == '[',
                    2 => std.mem.indexOf(u8, slice, "\"protocol\":1") != null,
                    3 => std.mem.indexOf(u8, slice, "\"count\":") != null,
                    4 => std.mem.indexOf(u8, slice, "\"ok\":true") != null,
                    else => false,
                };
                if (!ok) {
                    _ = ctx.failures.fetchAdd(1, .monotonic);
                } else {
                    _ = ctx.completed.fetchAdd(1, .monotonic);
                }
            }
        }
    };

    const peer_hex = std.fmt.bytesToHex(static_peer_pk, .lower);
    var send_cmd_buf: [128]u8 = undefined;
    const send_cmd = try std.fmt.bufPrint(&send_cmd_buf, "SEND {s} concurrent-msg", .{&peer_hex});
    var worker_ctx = WorkerCtx{ .pipe_path = path, .send_cmd = send_cmd };

    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, WorkerCtx.run, .{&worker_ctx});
    }

    // Concurrently hammer membership (upsert/remove forcing HashMap rehashes),
    // queue, and relay_core + control.poll() on the main thread.
    for (0..120) |i| {
        var pk: [32]u8 = @splat(0);
        std.mem.writeInt(u64, pk[0..8], @intCast(i + 100), .little);
        try membership.upsert(.{
            .pubkey = pk,
            .name = "",
            .state = .alive,
            .gossip_endpoint = messages.Endpoint.initV4(.{ 127, 0, 0, 1 }, @intCast(20000 + i)),
            .public_endpoint = null,
            .wg_pubkey = static_peer_wg,
            .mesh_ip = .{ 10, 99, 1, @intCast(i % 250 + 1) },
            .mesh_ip6 = @splat(0),
            .wg_port = 51830,
            .lamport = @intCast(i + 1),
            .last_seen_ns = 1,
            .suspected_at_ns = null,
            .last_rtt_ns = null,
            .handshake_complete = false,
        });
        core.stats.forwarded += 1;
        _ = control.poll();
        if (i >= 40) {
            var old_pk: [32]u8 = @splat(0);
            std.mem.writeInt(u64, old_pk[0..8], @intCast(i - 40 + 100), .little);
            membership.remove(old_pk);
        }
    }

    for (&threads) |t| t.join();
    try std.testing.expectEqual(@as(usize, 0), worker_ctx.failures.load(.acquire));
    try std.testing.expectEqual(@as(usize, 60), worker_ctx.completed.load(.acquire));
    try std.testing.expectEqual(@as(usize, 12), sender.count.load(.acquire));

    // Verify owner-authorized RELOAD works over the live named pipe via synchronized win_reload_flag.
    var reload_resp: [256]u8 = undefined;
    const reload_n = try requestWindows(path, "RELOAD", &reload_resp);
    try std.testing.expect(std.mem.indexOf(u8, reload_resp[0..reload_n], "\"reloading\":true") != null);
    try std.testing.expect(reload.load(.acquire));

    // 3. Verify shutdown (deinit) completes promptly even if an idle client is connected.
    var name_buf: [512]u16 = undefined;
    const pipe_name = try windowsPipeNameZ(path, &name_buf);
    var idle_client: win.HANDLE = win.windows.INVALID_HANDLE_VALUE;
    var idle_attempts: usize = 0;
    while (idle_attempts < 20) : (idle_attempts += 1) {
        idle_client = win.CreateFileW(
            pipe_name,
            0x80000000 | 0x40000000,
            0,
            null,
            3,
            0x00000080 | win.SECURITY_SQOS_PRESENT | win.SECURITY_IDENTIFICATION,
            null,
        );
        if (idle_client != win.windows.INVALID_HANDLE_VALUE) break;
        _ = win.WaitNamedPipeW(pipe_name, 200);
    }
    try std.testing.expect(idle_client != win.windows.INVALID_HANDLE_VALUE);
    defer _ = win.CloseHandle(idle_client);

    // Give the worker a moment to enter readWindowsLineWithStop on the idle client.
    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(20 * std.time.ns_per_ms), .awake) catch {};
    const t_stop = nowMonotonicNs();
    control.deinit(allocator);
    const stop_ms = @divTrunc(nowMonotonicNs() - t_stop, std.time.ns_per_ms);
    try std.testing.expect(stop_ms < 250);
}

test "P0-7 Windows ImpersonateNamedPipeClient fallback succeeds after ReadFile with SecurityIdentification client" {
    if (comptime !is_windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const path = try std.fmt.allocPrint(allocator, "\\\\.\\pipe\\meshguard-p07-imp-{s}", .{temp.sub_path});
    defer allocator.free(path);

    var name_buf: [512]u16 = undefined;
    const pipe_name = try windowsPipeNameZ(path, &name_buf);

    const sd = try windowsPipeCreateSecurityDescriptor();
    defer _ = win.LocalFree(sd);
    var sa = win.SECURITY_ATTRIBUTES{
        .nLength = @sizeOf(win.SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = sd,
        .bInheritHandle = win.FALSE,
    };
    const server_pipe = win.CreateNamedPipeW(
        pipe_name,
        0x00000003 | 0x00080000,
        win.PIPE_REJECT_REMOTE_CLIENTS,
        1,
        4096,
        4096,
        5000,
        @ptrCast(&sa),
    );
    try std.testing.expect(server_pipe != win.windows.INVALID_HANDLE_VALUE);
    defer _ = win.CloseHandle(server_pipe);

    const ClientTask = struct {
        pipe_path: []const u8,
        failed: bool = false,
        fn run(ctx: *@This()) void {
            var wbuf: [512]u16 = undefined;
            const pname = windowsPipeNameZ(ctx.pipe_path, &wbuf) catch {
                ctx.failed = true;
                return;
            };
            const h = win.CreateFileW(
                pname,
                0x80000000 | 0x40000000,
                0,
                null,
                3,
                0x00000080 | win.SECURITY_SQOS_PRESENT | win.SECURITY_IDENTIFICATION,
                null,
            );
            if (h == win.windows.INVALID_HANDLE_VALUE) {
                ctx.failed = true;
                return;
            }
            defer _ = win.CloseHandle(h);
            var written: win.DWORD = 0;
            const msg = "STATUS\n";
            if (win.WriteFile(h, @ptrCast(msg.ptr), @intCast(msg.len), &written, null) == win.FALSE or written != msg.len) {
                ctx.failed = true;
                return;
            }
            // Wait briefly for server to finish reading + impersonating before closing.
            var dummy: [16]u8 = undefined;
            var got: win.DWORD = 0;
            _ = win.ReadFile(h, @ptrCast(&dummy), @intCast(dummy.len), &got, null);
        }
    };

    var client_task = ClientTask{ .pipe_path = path };
    const client_thread = try std.Thread.spawn(.{}, ClientTask.run, .{&client_task});
    defer client_thread.join();

    const connected = win.ConnectNamedPipe(server_pipe, null);
    if (connected == win.FALSE) {
        try std.testing.expectEqual(@as(win.windows.Win32Error, @fromBackingInt(@intCast(535))), win.GetLastError());
    }
    defer _ = win.DisconnectNamedPipe(server_pipe);

    // After ReadFile receives the client's line, ImpersonateNamedPipeClient +
    // OpenThreadToken(TOKEN_QUERY) + immediate RevertToSelf() succeeds with a
    // SecurityIdentification SQOS client (matching requestWindows).
    var line_buf: [64]u8 = undefined;
    const n = try readWindowsLine(server_pipe, &line_buf);
    try std.testing.expectEqualStrings("STATUS\n", line_buf[0..n]);
    try std.testing.expect(windowsPipeClientAuthorizedViaImpersonation(server_pipe));
    try std.testing.expect(windowsPipeClientAuthorized(server_pipe));

    // Unblock client's ReadFile cleanly.
    var wrote: win.DWORD = 0;
    const ack = "OK\n";
    _ = win.WriteFile(server_pipe, @ptrCast(ack.ptr), @intCast(ack.len), &wrote, null);
    _ = win.FlushFileBuffers(server_pipe);
    try std.testing.expect(!client_task.failed);
}
