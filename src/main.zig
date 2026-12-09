const std = @import("std");
const AppPacket = @import("app_packet.zig");
const lib = @import("lib.zig");

const Config = lib.config.Config;
const Identity = lib.identity.Keys;
const posix = std.posix;
const linux = std.os.linux;

var runtime_io: ?std.Io = null;

/// Returns the process Io instance initialized in main().
fn zio() std.Io {
    return runtime_io orelse @panic("meshguard Io not initialized");
}

const version = @import("version.zig").version;

const usage =
    \\meshguard — decentralized WireGuard mesh VPN daemon
    \\
    \\USAGE:
    \\  meshguard <command> [options]
    \\
    \\COMMANDS:
    \\  up          Start the daemon and join the mesh
    \\  down        Stop the daemon
    \\  status      Show mesh status
    \\  connect     Direct peer connection via token exchange (no seed needed)
    \\  keygen      Generate a new identity keypair (--force to overwrite)
    \\  trust       Authorize a peer's public key (--name <label>)
    \\  trust --org Trust an organization's public key
    \\  revoke      Revoke a peer's public key
    \\  export      Print this node's public key
    \\  org-keygen  Generate a new org keypair
    \\  org-sign    Sign a node cert (--name <label>, --wg-pubkey <key>)
    \\  org-vouch   Vouch for an external node (auto-propagates to org members)
    \\  org-revoke  Sign an org certificate revocation
    \\  config show Show local node configuration (works offline)
    \\  service     Manage service access policies
    \\  send        Send encrypted message to peer (meshguard send <peer> <msg>)
    \\  recv        Receive next encrypted message (meshguard recv [--wait <ms>])
    \\  appsend     Send MGAPP1 channel message (meshguard appsend <peer> <channel> <msg>)
    \\  apprecv     Receive next message on a channel (meshguard apprecv <channel>)
    \\  appinfo     Print application-channel protocol and maxPayload
    \\  invite      Create an agent invite link (meshguard invite --seed <host:port> [--name <label>])
    \\  join        Join via an agent invite link (meshguard join <token>)
    \\  agent       Run the agent worker loop; executes the host's commands (meshguard agent --host <pubkey>)
    \\  upgrade     Upgrade to the latest release from GitHub
    \\  version     Print version
    \\
    \\OPTIONS:
    \\  --seed <host:port>        Seed peer (IP or hostname, can be repeated)
    \\  --dns <domain>            Discover seeds via DNS TXT records
    \\  --mdns                    Discover seeds via mDNS on LAN
    \\  --announce <ip>           Override public IP (skip STUN)
    \\  --kernel                  Use kernel WireGuard (requires root)
    \\  --gossip-only             Run discovery/rendezvous only, without TUN/WireGuard
    \\  --no-tun                  Alias for --gossip-only
    \\  --open                    Accept all peers (skip trust enforcement)
    \\  --relay                   Forward sealed frames only for clients proven by handshake
    \\  --max-clients <n>         Relay clients tracked at once (default 16384 with --relay)
    \\  --client-pps <n>          Frames per second each relay client may send (default 50)
    \\  --client-kbps <n>         KiB per second each relay client may send (default 256)
    \\  --forward-pps <n>         Frames per second forwarded for all clients (default 20000)
    \\  --trusted-handshake-source <ip>
    \\                            Limit handshakes from this address per port (a local gateway)
    \\  --legacy-wg-binding       Accept gossip-learned WireGuard keys for admitted clients
    \\  --opaque                  Relay that tells clients nothing about other clients (implies --relay)
    \\  --no-delivery-status      Do not tell senders why a frame was not forwarded
    \\  --reply-pps <n>           Answers to pings per second (default 5000)
    \\  --gossip-port <port>      Override gossip/listen UDP port (default 51821)
    \\  --encrypt-workers <n|auto> Parallel TX encrypt workers on Linux (default: auto, 0 = serial)
    \\  --control-path <path>     Override control socket path for this daemon
    \\  -h, --help               Show this help
    \\
;

fn getStdOut() std.Io.File {
    return std.Io.File.stdout();
}

fn getStdErr() std.Io.File {
    return std.Io.File.stderr();
}

fn writeFdNoErr(fd: posix.fd_t, data: []const u8) void {
    _ = std.c.write(fd, data.ptr, data.len);
}

fn writevFdNoErr(fd: posix.fd_t, iov: []const posix.iovec_const) void {
    _ = std.c.writev(fd, iov.ptr, @intCast(iov.len));
}

fn deleteFileAbsoluteNoErr(path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(zio(), path) catch {};
}

fn sleepNs(ns: i96) void {
    std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(ns), .awake) catch {};
}

fn nowUnixSecs() i64 {
    return @intCast(std.Io.Timestamp.now(zio(), .real).toSeconds());
}

fn nowAwakeNs() i128 {
    return @intCast(std.Io.Timestamp.now(zio(), .awake).toNanoseconds());
}

fn spawnChild(options: std.process.SpawnOptions) !std.process.Child {
    return std.process.spawn(zio(), options);
}

fn spawnAndWaitChild(options: std.process.SpawnOptions) !std.process.Child.Term {
    var child = try spawnChild(options);
    defer child.kill(zio());
    return child.wait(zio());
}

fn childExitCode(term: std.process.Child.Term) ?u8 {
    return switch (term) {
        .exited => |code| code,
        else => null,
    };
}

fn childExitedSuccessfully(term: std.process.Child.Term) bool {
    return childExitCode(term) == 0;
}

fn isChildStillRunning(child: *std.process.Child) bool {
    const id = child.id orelse return false;
    const is_win = comptime @import("builtin").target.os.tag == .windows;
    if (is_win) {
        const WaitForSingleObject = struct {
            extern "kernel32" fn WaitForSingleObject(hHandle: std.os.windows.HANDLE, dwMilliseconds: std.os.windows.DWORD) callconv(.winapi) std.os.windows.DWORD;
        }.WaitForSingleObject;
        const WAIT_TIMEOUT: std.os.windows.DWORD = 258;
        const res = WaitForSingleObject(id, 0);
        return res == WAIT_TIMEOUT;
    } else {
        var status: c_int = 0;
        while (true) {
            const res = std.c.waitpid(id, &status, 1); // 1 = WNOHANG
            if (res == 0) return true; // process is still running
            if (res > 0) return false; // child exited
            const err = std.posix.errno(res);
            if (err == .INTR) continue; // signal interrupted, retry
            return false; // ECHILD or error (child already reaped/no longer exists)
        }
    }
}

fn configuredStunServers(out: []lib.nat.Stun.StunServer) []const lib.nat.Stun.StunServer {
    const cfg = Config{};
    return lib.nat.Stun.configuredOrDefault(cfg.stun_servers, out);
}

pub fn main(init: std.process.Init) !void {
    runtime_io = init.io;
    const allocator = init.gpa;
    const arena = init.arena.allocator();

    // Initialize libsodium (AVX2 ChaCha20-Poly1305 assembly) only when the
    // resolved backend uses it. std.crypto path needs no init (meshguard#102).
    if (comptime @import("build_options").use_libsodium) {
        @import("crypto/sodium.zig").init();
    }

    // Initialize Winsock once for the whole process before any socket is created.
    // On Windows every socket/bind call fails with WSANOTINITIALISED until WSAStartup
    // runs; no-op on other platforms. Idempotent, so socket paths that also self-init
    // (see net/udp.zig) stay correct regardless of ordering.
    lib.net.Udp.ensureWinsockInit();

    const args = try init.minimal.args.toSlice(arena);

    if (args.len < 2) {
        try getStdErr().writeStreamingAll(zio(), usage);
        std.process.exit(1);
    }

    const command = args[1];

    if (std.mem.eql(u8, command, "version") or std.mem.eql(u8, command, "--version")) {
        try getStdOut().writeStreamingAll(zio(), "meshguard " ++ version ++ "\n");
        return;
    }

    if (std.mem.eql(u8, command, "-h") or std.mem.eql(u8, command, "--help") or std.mem.eql(u8, command, "help")) {
        try getStdOut().writeStreamingAll(zio(), usage);
        return;
    }

    if (std.mem.eql(u8, command, "keygen")) {
        try cmdKeygen(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "export")) {
        try cmdExport(allocator);
        return;
    }

    if (std.mem.eql(u8, command, "trust")) {
        if (args.len < 3) {
            try getStdErr().writeStreamingAll(zio(), "error: 'trust' requires a public key or path argument\n");
            std.process.exit(1);
        }
        try cmdTrust(allocator, args[2], args[3..]);
        return;
    }

    if (std.mem.eql(u8, command, "revoke")) {
        if (args.len < 3) {
            try getStdErr().writeStreamingAll(zio(), "error: 'revoke' requires a public key or name argument\n");
            std.process.exit(1);
        }
        try cmdRevoke(allocator, args[2]);
        return;
    }

    if (std.mem.eql(u8, command, "up")) {
        try cmdUp(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "connect")) {
        try cmdConnect(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "down")) {
        try cmdDown(allocator);
        return;
    }

    if (std.mem.eql(u8, command, "status")) {
        try cmdStatus(allocator);
        return;
    }

    if (std.mem.eql(u8, command, "upgrade")) {
        try cmdUpgrade(allocator);
        return;
    }

    if (std.mem.eql(u8, command, "org-keygen")) {
        try cmdOrgKeygen(allocator);
        return;
    }

    if (std.mem.eql(u8, command, "org-sign")) {
        if (args.len < 3) {
            try getStdErr().writeStreamingAll(zio(), "error: 'org-sign' requires a node public key or .pub file\n");
            std.process.exit(1);
        }
        try cmdOrgSign(allocator, args[2], args[3..]);
        return;
    }

    if (std.mem.eql(u8, command, "org-vouch")) {
        if (args.len < 3) {
            try getStdErr().writeStreamingAll(zio(), "error: 'org-vouch' requires a node public key or .pub file\n");
            std.process.exit(1);
        }
        try cmdOrgVouch(allocator, args[2]);
        return;
    }

    if (std.mem.eql(u8, command, "org-revoke")) {
        if (args.len < 3) {
            try getStdErr().writeStreamingAll(zio(), "error: 'org-revoke' requires a node public key or .pub file\n");
            std.process.exit(1);
        }
        try cmdOrgRevoke(allocator, args[2], args[3..]);
        return;
    }

    if (std.mem.eql(u8, command, "config")) {
        if (args.len < 3 or !std.mem.eql(u8, args[2], "show")) {
            try getStdErr().writeStreamingAll(zio(), "usage: meshguard config show\n");
            std.process.exit(1);
        }
        try cmdConfigShow(allocator);
        return;
    }

    if (std.mem.eql(u8, command, "service")) {
        try cmdService(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "send")) {
        if (args.len < 3) {
            try getStdErr().writeStreamingAll(zio(), "usage: meshguard send <peer-pubkey-hex-or-b64> <message>\n");
            std.process.exit(1);
        }
        try cmdSend(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "recv")) {
        try cmdRecv(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "appsend")) {
        if (args.len < 4) {
            try getStdErr().writeStreamingAll(zio(), "usage: meshguard appsend <peer-pubkey-hex-or-b64> <channel> <message>\n");
            std.process.exit(1);
        }
        try cmdAppSend(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "apprecv")) {
        if (args.len < 3) {
            try getStdErr().writeStreamingAll(zio(), "usage: meshguard apprecv <channel> [--wait <ms>]\n");
            std.process.exit(1);
        }
        try cmdAppRecv(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "appinfo")) {
        try cmdAppInfo(allocator);
        return;
    }

    if (std.mem.eql(u8, command, "invite")) {
        try cmdInvite(allocator, args[2..]);
        return;
    }

    if (std.mem.eql(u8, command, "join")) {
        if (args.len < 3) {
            try getStdErr().writeStreamingAll(zio(), "usage: meshguard join <invite-token>\n");
            std.process.exit(1);
        }
        try cmdJoin(allocator, args[0], args[2]);
        return;
    }

    if (std.mem.eql(u8, command, "agent")) {
        try cmdAgent(allocator, args[2..]);
        return;
    }

    try getStdErr().writeStreamingAll(zio(), "error: unknown command\n\n");
    try getStdErr().writeStreamingAll(zio(), usage);
    std.process.exit(1);
}

// ─── Command implementations ───

fn resolveGossipPort(allocator: std.mem.Allocator, extra_args: []const []const u8) Config.GossipPortError!u16 {
    if (Config.getEnvVarOwned(allocator, Config.GOSSIP_PORT_ENV) catch null) |val| {
        defer allocator.free(val);
        return Config.resolveGossipPort(extra_args, val);
    }
    return Config.resolveGossipPort(extra_args, null);
}

fn writeInvalidGossipPort(stderr: std.Io.File) !void {
    try stderr.writeStreamingAll(zio(), "error: invalid --gossip-port or MESHGUARD_GOSSIP_PORT (expected UDP port 1-65535)\n");
}

fn writeFormatted(file: std.Io.File, comptime fmt: []const u8, args: anytype) !void {
    var buf: [4096]u8 = undefined;
    const msg = try std.fmt.bufPrint(&buf, fmt, args);
    try file.writeStreamingAll(zio(), msg);
}

/// Read all available bytes from an Io.File into buf. Returns number of bytes read.
fn readAll(file: std.Io.File, buf: []u8) !usize {
    var reader = file.reader(zio(), &.{});
    var total: usize = 0;
    while (total < buf.len) {
        const n = reader.interface.readSliceShort(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    return total;
}

/// Read a single chunk from an Io.File. Useful for interactive stdin prompts.
fn readSome(file: std.Io.File, buf: []u8) !usize {
    var reader = file.reader(zio(), &.{});
    return try reader.interface.readSliceShort(buf);
}

fn cmdKeygen(allocator: std.mem.Allocator, extra_args: []const []const u8) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    // Parse --force flag
    var force = false;
    for (extra_args) |arg| {
        if (std.mem.eql(u8, arg, "--force")) {
            force = true;
        }
    }

    // Check if identity already exists
    if (!force) {
        if (Identity.load(allocator, config_dir)) |existing| {
            _ = existing;
            const stderr = getStdErr();
            try stderr.writeStreamingAll(zio(), "error: identity already exists. Use 'meshguard keygen --force' to overwrite.\n");

            // Show existing public key for convenience
            const pk_path = try std.fs.path.join(allocator, &.{ config_dir, "identity.pub" });
            defer allocator.free(pk_path);
            const pk_file = try std.Io.Dir.openFileAbsolute(zio(), pk_path, .{});
            defer pk_file.close(zio());
            var pk_raw: [45]u8 = undefined;
            const pk_read = try readAll(pk_file, &pk_raw);
            const pk_b64 = std.mem.trimEnd(u8, pk_raw[0..pk_read], "\n\r ");
            try writeFormatted(stderr, "Existing public key: {s}\n", .{pk_b64});

            std.process.exit(1);
        } else |_| {
            // No existing identity — proceed with generation
        }
    }

    const kp = Identity.generate();
    try Identity.save(allocator, config_dir, kp);

    var b64_buf: [44]u8 = undefined;
    const pub_b64 = std.base64.standard.Encoder.encode(&b64_buf, &kp.public_key.toBytes());

    const stdout = getStdOut();
    try stdout.writeStreamingAll(zio(), "Identity keypair generated.\n");
    try writeFormatted(stdout, "Public key: {s}\n", .{pub_b64});
    try writeFormatted(stdout, "Saved to:   {s}/\n", .{config_dir});
}

fn cmdExport(allocator: std.mem.Allocator) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    const kp = Identity.load(allocator, config_dir) catch |err| {
        if (err == error.FileNotFound) {
            try getStdErr().writeStreamingAll(zio(), "error: no identity found. Run 'meshguard keygen' first.\n");
            std.process.exit(1);
        }
        return err;
    };

    var buf: [44]u8 = undefined;
    const pub_b64 = std.base64.standard.Encoder.encode(&buf, &kp.public_key.toBytes());

    const stdout = getStdOut();
    try stdout.writeStreamingAll(zio(), pub_b64);
    try stdout.writeStreamingAll(zio(), "\n");
}

fn cmdTrust(allocator: std.mem.Allocator, key_or_path: []const u8, extra_args: []const []const u8) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    // Check for --org flag first
    var is_org = false;
    var peer_name: ?[]const u8 = null;
    var i: usize = 0;
    while (i < extra_args.len) : (i += 1) {
        if (std.mem.eql(u8, extra_args[i], "--org")) {
            is_org = true;
        } else if (std.mem.eql(u8, extra_args[i], "--name")) {
            if (i + 1 < extra_args.len) {
                peer_name = extra_args[i + 1];
                i += 1;
            } else {
                try getStdErr().writeStreamingAll(zio(), "error: --name requires a value\n");
                std.process.exit(1);
            }
        }
    }

    // Names become file names under the config directory ("<name>.pub" / "<name>.org").
    if (peer_name) |requested| {
        if (!lib.identity.Trust.isValidName(requested)) {
            try getStdErr().writeStreamingAll(zio(), "error: invalid --name: use 1-64 characters from A-Z a-z 0-9 . _ - (not starting with '-' or '.')\n");
            std.process.exit(1);
        }
    }

    if (is_org) {
        return cmdTrustOrg(allocator, config_dir, key_or_path, peer_name);
    }

    // Step 1: Validate the key
    var key_b64_buf: [44]u8 = undefined;
    var pk_bytes: [32]u8 = undefined;
    if (lib.identity.Trust.validateKey(key_or_path, &key_b64_buf, &pk_bytes)) |err_msg| {
        try writeFormatted(getStdErr(), "error: {s}\n", .{err_msg});
        std.process.exit(1);
    }

    // Determine the key b64 string and name
    const key_b64: []const u8 = blk: {
        for (key_b64_buf, 0..) |c, idx| {
            if (c == 0) break :blk key_b64_buf[0..idx];
        }
        break :blk &key_b64_buf;
    };

    const auto_name: []const u8 = if (std.fs.path.isAbsolute(key_or_path) or std.mem.endsWith(u8, key_or_path, ".pub"))
        std.fs.path.stem(key_or_path)
    else if (key_or_path.len >= 8)
        key_or_path[0..8]
    else
        key_or_path;

    // A derived name must also be a safe file name: a key's first eight base64
    // characters may contain '/' or '+', so fall back to hex of the key then.
    var auto_hex: [8]u8 = undefined;
    const name: []const u8 = peer_name orelse if (lib.identity.Trust.isValidName(auto_name)) auto_name else blk: {
        auto_hex = std.fmt.bytesToHex(pk_bytes[0..4].*, .lower);
        break :blk &auto_hex;
    };
    const stdout = getStdOut();
    const stderr = getStdErr();

    // Step 2: Check if this exact key already exists under any name
    if (try lib.identity.Trust.findExistingByKey(allocator, config_dir, key_b64)) |existing_name| {
        defer allocator.free(existing_name);

        if (std.mem.eql(u8, existing_name, name)) {
            // Same key, same name — already trusted
            try writeFormatted(stdout, "Peer '{s}' is already trusted.\n", .{name});
            return;
        } else {
            // Same key, different name — rename it
            try lib.identity.Trust.removeKeyFile(allocator, config_dir, existing_name);
            try lib.identity.Trust.addAuthorizedKey(allocator, config_dir, key_b64, name);
            try writeFormatted(stdout, "Peer renamed from '{s}' to '{s}'.\n", .{ existing_name, name });
            return;
        }
    }

    // Step 3: Check if the target name already exists with a different key
    if (try lib.identity.Trust.checkNameConflict(allocator, config_dir, name, key_b64)) |conflict| {
        if (conflict.key_matches) {
            // Same key same name (shouldn't reach here, but just in case)
            try writeFormatted(stdout, "Peer '{s}' is already trusted.\n", .{name});
            return;
        }

        // Different key, same name — prompt user
        try writeFormatted(stderr, "warning: peer '{s}' already exists with a different key.\n", .{name});
        try stderr.writeStreamingAll(zio(), "Overwrite? [y/N] ");

        // Read user input
        const stdin_file = std.Io.File.stdin();
        var input_buf: [16]u8 = undefined;
        const read = readAll(stdin_file, &input_buf) catch 0;
        const answer = std.mem.trimEnd(u8, input_buf[0..read], "\n\r ");

        if (answer.len > 0 and (answer[0] == 'y' or answer[0] == 'Y')) {
            try lib.identity.Trust.addAuthorizedKey(allocator, config_dir, key_b64, name);
            try writeFormatted(stdout, "Peer '{s}' updated with new key.\n", .{name});
        } else {
            try stderr.writeStreamingAll(zio(), "Aborted.\n");
            std.process.exit(1);
        }
        return;
    }

    // Step 4: New key, new name — just add it
    try lib.identity.Trust.addAuthorizedKey(allocator, config_dir, key_b64, name);
    try writeFormatted(stdout, "Peer '{s}' trusted.\n", .{name});
}

/// Trust an org public key — auto-accept nodes signed by this org.
fn cmdTrustOrg(allocator: std.mem.Allocator, config_dir: []const u8, key_or_path: []const u8, name_override: ?[]const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();
    const Org = lib.identity.Org;

    // Validate the key
    var key_b64_buf: [44]u8 = undefined;
    var pk_bytes: [32]u8 = undefined;
    if (lib.identity.Trust.validateKey(key_or_path, &key_b64_buf, &pk_bytes)) |err_msg| {
        try writeFormatted(stderr, "error: {s}\n", .{err_msg});
        std.process.exit(1);
    }

    const key_b64: []const u8 = blk: {
        for (key_b64_buf, 0..) |c, idx| {
            if (c == 0) break :blk key_b64_buf[0..idx];
        }
        break :blk &key_b64_buf;
    };

    // Derive deterministic domain for the name
    const domain = Org.deriveOrgDomain(pk_bytes);
    const name = name_override orelse &domain;

    try lib.identity.Trust.addTrustedOrg(allocator, config_dir, key_b64, name);
    try writeFormatted(stdout, "Org '{s}' trusted (domain: {s}.mesh).\n", .{ name, domain });
    try writeFormatted(stdout, "Nodes signed by this org will be auto-accepted.\n", .{});
}

/// Generate an org Ed25519 keypair.
fn cmdOrgKeygen(allocator: std.mem.Allocator) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    const stdout = getStdOut();
    const stderr = getStdErr();
    const Org = lib.identity.Org;

    // Check if org key already exists
    const org_key_path = try std.fs.path.join(allocator, &.{ config_dir, "org", "org.key" });
    defer allocator.free(org_key_path);

    if (std.Io.Dir.accessAbsolute(zio(), org_key_path, .{})) |_| {
        try stderr.writeStreamingAll(zio(), "error: org keypair already exists. Use --force to overwrite.\n");
        std.process.exit(1);
    } else |_| {}

    const kp = Org.generateOrgKeyPair();
    try Org.saveOrgKeyPair(allocator, config_dir, kp);

    var pk_buf: [44]u8 = undefined;
    const pk_b64 = std.base64.standard.Encoder.encode(&pk_buf, &kp.public_key.toBytes());
    const domain = Org.deriveOrgDomain(kp.public_key.toBytes());

    try writeFormatted(stdout, "Org keypair generated.\n", .{});
    try writeFormatted(stdout, "  public key: {s}\n", .{pk_b64});
    try writeFormatted(stdout, "  domain:     {s}.mesh\n", .{domain});
    try writeFormatted(stdout, "\nShare the public key with peers who should trust your org.\n", .{});
    try writeFormatted(stdout, "Sign nodes with: meshguard org-sign <node.pub> --name <label> [--wg-pubkey <key>]\n", .{});
}

/// Decode a standard Base64 string into a fixed-size output buffer, verifying
/// exact decoded length BEFORE writing to `out` (Zig's Decoder.decode does not
/// bounds-check `dest.len`, so unpadded 44-char strings decode to 33 bytes).
fn decodeBase64Exact(comptime N: usize, src: []const u8, out: *[N]u8) !void {
    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(src) catch return error.InvalidBase64;
    if (decoded_len != N) return error.InvalidLength;
    std.base64.standard.Decoder.decode(out, src) catch return error.InvalidBase64;
}

/// Sign a node's public key with the org private key, producing a NodeCertificate.
fn loadRaw32KeyArg(key_or_path: []const u8, out: *[32]u8) !void {
    var raw_buf: [256]u8 = undefined;
    const key_text = blk: {
        const file = std.Io.Dir.cwd().openFile(zio(), key_or_path, .{}) catch break :blk key_or_path;
        defer file.close(zio());
        var reader = file.reader(zio(), &.{});
        var total: usize = 0;
        while (total < raw_buf.len) {
            const n = reader.interface.readSliceShort(raw_buf[total..]) catch return error.InvalidKey;
            if (n == 0) break;
            total += n;
        }
        break :blk std.mem.trim(u8, raw_buf[0..total], "\n\r \t");
    };
    decodeBase64Exact(32, key_text, out) catch return error.InvalidKey;
}

fn cmdOrgSign(allocator: std.mem.Allocator, node_key_path: []const u8, extra_args: []const []const u8) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    const stdout = getStdOut();
    const stderr = getStdErr();
    const Org = lib.identity.Org;

    // Parse --name and --expires from extra args
    var node_name: []const u8 = "node";
    var expires_at: i64 = 0; // default: never
    var wg_pubkey: ?[32]u8 = null;
    var j: usize = 0;
    while (j < extra_args.len) : (j += 1) {
        if (std.mem.eql(u8, extra_args[j], "--name")) {
            if (j + 1 < extra_args.len) {
                node_name = extra_args[j + 1];
                j += 1;
            }
        } else if (std.mem.eql(u8, extra_args[j], "--expires")) {
            if (j + 1 < extra_args.len) {
                // A typo here must not silently issue a never-expiring certificate.
                expires_at = std.fmt.parseInt(i64, extra_args[j + 1], 10) catch {
                    try stderr.writeStreamingAll(zio(), "error: --expires must be a Unix timestamp in seconds (0 = never)\n");
                    std.process.exit(1);
                };
                if (expires_at < 0) {
                    try stderr.writeStreamingAll(zio(), "error: --expires must not be negative\n");
                    std.process.exit(1);
                }
                j += 1;
            }
        } else if (std.mem.eql(u8, extra_args[j], "--wg-pubkey")) {
            if (j + 1 < extra_args.len) {
                var parsed: [32]u8 = undefined;
                loadRaw32KeyArg(extra_args[j + 1], &parsed) catch {
                    try stderr.writeStreamingAll(zio(), "error: invalid WireGuard public key (expected base64 32-byte key or file)\n");
                    std.process.exit(1);
                };
                if (std.mem.allEqual(u8, &parsed, 0)) {
                    try stderr.writeStreamingAll(zio(), "error: invalid WireGuard public key (all-zero key)\n");
                    std.process.exit(1);
                }
                wg_pubkey = parsed;
                j += 1;
            } else {
                try stderr.writeStreamingAll(zio(), "error: --wg-pubkey requires a value\n");
                std.process.exit(1);
            }
        }
    }

    // The name becomes "<name>.cert" under the config directory.
    if (!lib.identity.Trust.isValidName(node_name)) {
        try stderr.writeStreamingAll(zio(), "error: invalid --name: use 1-64 characters from A-Z a-z 0-9 . _ - (not starting with '-' or '.')\n");
        std.process.exit(1);
    }

    // Load org keypair
    const org_kp = Org.loadOrgKeyPair(allocator, config_dir) catch {
        try stderr.writeStreamingAll(zio(), "error: no org keypair found. Run 'meshguard org-keygen' first.\n");
        std.process.exit(1);
    };

    // Validate node key
    var key_b64_buf: [44]u8 = undefined;
    var node_pk_bytes: [32]u8 = undefined;
    if (lib.identity.Trust.validateKey(node_key_path, &key_b64_buf, &node_pk_bytes)) |err_msg| {
        try writeFormatted(stderr, "error: {s}\n", .{err_msg});
        std.process.exit(1);
    }

    // Issue certificate
    const cert = if (wg_pubkey) |wg|
        Org.issueCertificateV2(org_kp, node_pk_bytes, wg, node_name, expires_at) catch {
            try stderr.writeStreamingAll(zio(), "error: failed to sign certificate\n");
            std.process.exit(1);
        }
    else
        Org.issueCertificate(org_kp, node_pk_bytes, node_name, expires_at) catch {
            try stderr.writeStreamingAll(zio(), "error: failed to sign certificate\n");
            std.process.exit(1);
        };

    // Save certificate
    const cert_filename = try std.fmt.allocPrint(allocator, "{s}.cert", .{node_name});
    defer allocator.free(cert_filename);

    const cert_path = try std.fs.path.join(allocator, &.{ config_dir, cert_filename });
    defer allocator.free(cert_path);

    try Org.saveCertificate(allocator, cert_path, &cert);

    const domain = Org.deriveOrgDomain(org_kp.public_key.toBytes());
    try writeFormatted(stdout, "Certificate signed for '{s}'.\n", .{node_name});
    try writeFormatted(stdout, "  version:     v{d}\n", .{cert.version});
    try writeFormatted(stdout, "  mesh domain: {s}.{s}.mesh\n", .{ node_name, domain });
    try writeFormatted(stdout, "  saved to:    {s}\n", .{cert_path});
    if (expires_at == 0) {
        try stdout.writeStreamingAll(zio(), "  expires:     never\n");
    } else {
        try writeFormatted(stdout, "  expires:     {d}\n", .{expires_at});
    }
    try writeFormatted(stdout, "\nCopy this file to the node as: ~/.config/meshguard/node.cert\n", .{});
}

fn cmdOrgVouch(allocator: std.mem.Allocator, node_key_arg: []const u8) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    const stdout = getStdOut();
    const stderr = getStdErr();
    const Org = lib.identity.Org;

    // Load org keypair
    const org_kp = Org.loadOrgKeyPair(allocator, config_dir) catch {
        try stderr.writeStreamingAll(zio(), "error: no org keypair found. Run 'meshguard org-keygen' first.\n");
        std.process.exit(1);
    };

    // Validate the external node pubkey
    var key_b64_buf: [44]u8 = undefined;
    var node_pk_bytes: [32]u8 = undefined;
    if (lib.identity.Trust.validateKey(node_key_arg, &key_b64_buf, &node_pk_bytes)) |err_msg| {
        try writeFormatted(stderr, "error: {s}\n", .{err_msg});
        std.process.exit(1);
    }

    // Create lamport timestamp (unix seconds — good enough for vouch ordering)
    const lamport: u64 = @intCast(@max(nowUnixSecs(), 0));

    // Sign the vouch: Ed25519(vouched_pubkey ‖ lamport)
    var sign_buf: [40]u8 = undefined;
    @memcpy(sign_buf[0..32], &node_pk_bytes);
    std.mem.writeInt(u64, sign_buf[32..40], lamport, .little);

    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = Ed25519.KeyPair.fromSecretKey(org_kp.secret_key) catch {
        try stderr.writeStreamingAll(zio(), "error: failed to derive signing key\n");
        std.process.exit(1);
    };
    const signature = kp.sign(&sign_buf, null) catch {
        try stderr.writeStreamingAll(zio(), "error: failed to sign vouch\n");
        std.process.exit(1);
    };

    // Save vouch to config dir for gossip broadcast
    const vouch_dir = try std.fs.path.join(allocator, &.{ config_dir, "vouched" });
    defer allocator.free(vouch_dir);
    std.Io.Dir.cwd().createDirPath(zio(), vouch_dir) catch {};

    // Use first 8 hex chars of node pubkey as filename
    var hex_buf: [16]u8 = undefined;
    const hex = std.fmt.bufPrint(&hex_buf, "{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}{x:0>2}", .{
        node_pk_bytes[0], node_pk_bytes[1], node_pk_bytes[2], node_pk_bytes[3],
        node_pk_bytes[4], node_pk_bytes[5], node_pk_bytes[6], node_pk_bytes[7],
    }) catch "vouch";

    const vouch_filename = try std.fmt.allocPrint(allocator, "{s}.vouch", .{hex});
    defer allocator.free(vouch_filename);

    const vouch_path = try std.fs.path.join(allocator, &.{ vouch_dir, vouch_filename });
    defer allocator.free(vouch_path);

    // Write binary vouch: [32B org_pubkey][32B vouched_pubkey][8B lamport][64B signature]
    const org_pub_bytes = org_kp.public_key.toBytes();
    var vouch_data: [136]u8 = undefined;
    @memcpy(vouch_data[0..32], &org_pub_bytes);
    @memcpy(vouch_data[32..64], &node_pk_bytes);
    std.mem.writeInt(u64, vouch_data[64..72], lamport, .little);
    @memcpy(vouch_data[72..136], &signature.toBytes());

    const file = try std.Io.Dir.createFileAbsolute(zio(), vouch_path, .{});
    defer file.close(zio());
    try file.writeStreamingAll(zio(), &vouch_data);

    const b64 = std.base64.standard.Encoder;
    var node_b64: [44]u8 = undefined;
    _ = b64.encode(&node_b64, &node_pk_bytes);

    try writeFormatted(stdout, "Vouch signed for external node.\n", .{});
    try writeFormatted(stdout, "  node pubkey: {s}\n", .{node_b64});
    try writeFormatted(stdout, "  saved to:    {s}\n", .{vouch_path});
    try stdout.writeStreamingAll(zio(), "\nThis vouch will be gossiped to all org members on next 'meshguard up'.\n");
    try stdout.writeStreamingAll(zio(), "All nodes trusting this org will auto-accept the vouched node.\n");
}

fn cmdOrgRevoke(allocator: std.mem.Allocator, node_key_arg: []const u8, extra_args: []const []const u8) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    const stdout = getStdOut();
    const stderr = getStdErr();
    const Org = lib.identity.Org;

    var reason: u8 = 2; // admin-removed
    var i: usize = 0;
    while (i < extra_args.len) : (i += 1) {
        if (std.mem.eql(u8, extra_args[i], "--reason")) {
            if (i + 1 >= extra_args.len) {
                try stderr.writeStreamingAll(zio(), "error: --reason requires a value\n");
                std.process.exit(1);
            }
            reason = Org.parseRevokeReason(extra_args[i + 1]) orelse {
                try stderr.writeStreamingAll(zio(), "error: invalid revocation reason (use unspecified, key-compromised, or admin-removed)\n");
                std.process.exit(1);
            };
            i += 1;
        } else {
            try writeFormatted(stderr, "error: unknown org-revoke option '{s}'\n", .{extra_args[i]});
            std.process.exit(1);
        }
    }

    const org_kp = Org.loadOrgKeyPair(allocator, config_dir) catch {
        try stderr.writeStreamingAll(zio(), "error: no org keypair found. Run 'meshguard org-keygen' first.\n");
        std.process.exit(1);
    };

    var key_b64_buf: [44]u8 = undefined;
    var node_pk_bytes: [32]u8 = undefined;
    if (lib.identity.Trust.validateKey(node_key_arg, &key_b64_buf, &node_pk_bytes)) |err_msg| {
        try writeFormatted(stderr, "error: {s}\n", .{err_msg});
        std.process.exit(1);
    }

    const lamport: u64 = @intCast(@max(nowUnixSecs(), 0));
    const revoke = Org.issueOrgRevoke(org_kp, node_pk_bytes, reason, lamport) catch {
        try stderr.writeStreamingAll(zio(), "error: failed to sign revocation\n");
        std.process.exit(1);
    };

    const revoke_path = try Org.saveOrgRevoke(allocator, config_dir, revoke);
    defer allocator.free(revoke_path);

    var node_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&node_b64, &node_pk_bytes);

    try stdout.writeStreamingAll(zio(), "Org revocation signed.\n");
    try writeFormatted(stdout, "  node pubkey: {s}\n", .{node_b64});
    try writeFormatted(stdout, "  reason:      {s} ({d})\n", .{ Org.revokeReasonName(reason), reason });
    try writeFormatted(stdout, "  lamport:     {d}\n", .{lamport});
    try writeFormatted(stdout, "  saved to:    {s}\n", .{revoke_path});
    try stdout.writeStreamingAll(zio(), "\nThis revocation will be broadcast to known peers on next 'meshguard up'.\n");
}

const StartupTrust = struct {
    authorized_peers: []lib.identity.Trust.AuthorizedPeer = &.{},
    trusted_orgs: []lib.identity.Trust.TrustedOrg = &.{},
    org_revocations: []lib.protocol.Messages.OrgCertRevoke = &.{},

    fn deinit(self: *StartupTrust, allocator: std.mem.Allocator) void {
        for (self.authorized_peers) |peer| allocator.free(peer.name);
        if (self.authorized_peers.len > 0) allocator.free(self.authorized_peers);
        for (self.trusted_orgs) |org| allocator.free(org.name);
        if (self.trusted_orgs.len > 0) allocator.free(self.trusted_orgs);
        if (self.org_revocations.len > 0) allocator.free(self.org_revocations);
        self.* = .{};
    }
};

const StartupTrustDiag = struct {
    source: []const u8 = "",
    err: ?anyerror = null,
};

/// Load trust lists and pending org revocations at daemon startup, failing closed
/// on any real filesystem/permission error (treating only `FileNotFound` as empty)
/// and refusing to start an unconfigured open mesh on non-relay nodes unless
/// `--open` was explicitly passed (P0-10).
fn loadStartupTrust(
    allocator: std.mem.Allocator,
    config_dir: []const u8,
    open_mode: bool,
    is_relay: bool,
    diag: ?*StartupTrustDiag,
) !StartupTrust {
    var result = StartupTrust{};
    errdefer result.deinit(allocator);

    if (!open_mode) {
        result.authorized_peers = lib.identity.Trust.loadAuthorizedKeys(allocator, config_dir) catch |err| blk: {
            if (err == error.FileNotFound) break :blk &.{};
            if (diag) |d| d.* = .{ .source = "authorized_keys/", .err = err };
            return err;
        };

        result.trusted_orgs = lib.identity.Trust.loadTrustedOrgs(allocator, config_dir) catch |err| blk: {
            if (err == error.FileNotFound) break :blk &.{};
            if (diag) |d| d.* = .{ .source = "trusted_orgs/", .err = err };
            return err;
        };

        if (result.authorized_peers.len == 0 and result.trusted_orgs.len == 0 and !is_relay) {
            return error.EmptyTrustList;
        }
    }

    result.org_revocations = lib.identity.Org.loadOrgRevocations(allocator, config_dir) catch |err| blk: {
        if (err == error.FileNotFound) break :blk &.{};
        if (diag) |d| d.* = .{ .source = "revoked/", .err = err };
        return err;
    };

    return result;
}

/// Load and resolve `services/` policies for `meshguard up`, refusing to start
/// `--kernel` WireGuard mode when any active policy is configured because kernel
/// WireGuard bypasses userspace `ServiceFilter` enforcement (P0-14).
fn loadServiceFilterForUp(
    config_dir: []const u8,
    use_kernel_wg: bool,
    gossip_only: bool,
    policy_diag: *lib.services.Policy.LoadDiagnostics,
) !lib.services.Policy.ServiceFilter {
    const ServicePolicy = lib.services.Policy;
    var service_filter = try ServicePolicy.ServiceFilter.loadFromDir(config_dir, policy_diag);
    service_filter.resolveAliases(config_dir);
    service_filter.resolveOrgNames(config_dir);
    if (use_kernel_wg and !gossip_only and !service_filter.isAllowAll()) {
        return error.KernelModeServicePolicyUnsupported;
    }
    return service_filter;
}

fn cmdRevoke(allocator: std.mem.Allocator, key_or_name: []const u8) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    try lib.identity.Trust.removeAuthorizedKey(allocator, config_dir, key_or_name);

    try getStdOut().writeStreamingAll(zio(), "Peer revoked.\n");
}

fn cmdUp(allocator: std.mem.Allocator, extra_args: []const []const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    // Parse --seed, --announce, --kernel, --dns, --mdns, and --encrypt-workers arguments
    const messages = @import("protocol/messages.zig");
    var seed_buf: [16]messages.Endpoint = undefined;
    var seed_count: usize = 0;
    var announce_addr: ?messages.Endpoint = null;
    var use_kernel_wg: bool = false;
    var dns_domain: []const u8 = "";
    var use_mdns: bool = false;
    var encrypt_workers: ?usize = null; // null = auto (multi-core pipeline, 1-core serial)
    var open_mode: bool = false; // --open: skip trust, accept any peer
    var gossip_only: bool = false; // --gossip-only/--no-tun: seed/rendezvous mode
    var relay_flags = RelayFlags{};
    var trust_reload: TrustReload = undefined;
    var control_path_flag: ?[]const u8 = null;
    // Collect raw seed strings for hostname resolution
    var seed_strs: [16][]const u8 = undefined;
    var seed_str_count: usize = 0;
    {
        var i: usize = 0;
        while (i < extra_args.len) : (i += 1) {
            if (std.mem.eql(u8, extra_args[i], "--help") or std.mem.eql(u8, extra_args[i], "-h")) {
                try getStdOut().writeStreamingAll(zio(), usage);
                return;
            } else if (std.mem.eql(u8, extra_args[i], "--control-path")) {
                if (i + 1 >= extra_args.len) return error.InvalidControlPath;
                i += 1;
                control_path_flag = extra_args[i];
            } else if (std.mem.eql(u8, extra_args[i], "--gossip-port") and i + 1 < extra_args.len) {
                i += 1;
                // Parsed by resolveGossipPort; consume the value so it is not treated as unknown.
            } else if (std.mem.eql(u8, extra_args[i], "--seed") and i + 1 < extra_args.len) {
                i += 1;
                if (seed_str_count < seed_strs.len) {
                    seed_strs[seed_str_count] = extra_args[i];
                    seed_str_count += 1;
                }
            } else if (std.mem.eql(u8, extra_args[i], "--announce") and i + 1 < extra_args.len) {
                i += 1;
                // Parse IP address (just the IP, ports come from config)
                const ip_str_arg = extra_args[i];
                announce_addr = if (parseIpv4(ip_str_arg)) |addr|
                    messages.Endpoint.initV4(addr, 0)
                else
                    parseIpv6Endpoint(ip_str_arg, 0);
                if (announce_addr == null) {
                    try writeFormatted(stderr, "warning: ignoring invalid announce address '{s}'\n", .{ip_str_arg});
                }
            } else if (std.mem.eql(u8, extra_args[i], "--kernel")) {
                use_kernel_wg = true;
            } else if (std.mem.eql(u8, extra_args[i], "--dns") and i + 1 < extra_args.len) {
                i += 1;
                dns_domain = extra_args[i];
            } else if (std.mem.eql(u8, extra_args[i], "--mdns")) {
                use_mdns = true;
            } else if (std.mem.eql(u8, extra_args[i], "--encrypt-workers") and i + 1 < extra_args.len) {
                i += 1;
                if (std.mem.eql(u8, extra_args[i], "auto")) {
                    encrypt_workers = null;
                } else if (std.fmt.parseInt(usize, extra_args[i], 10)) |n| {
                    encrypt_workers = n;
                } else |_| {
                    try writeFormatted(stderr, "warning: ignoring invalid --encrypt-workers value '{s}'\n", .{extra_args[i]});
                }
            } else if (std.mem.eql(u8, extra_args[i], "--open")) {
                open_mode = true;
            } else if (std.mem.eql(u8, extra_args[i], "--gossip-only") or std.mem.eql(u8, extra_args[i], "--no-tun")) {
                gossip_only = true;
            } else if (relay_flags.parse(extra_args, &i) catch |err| {
                try writeFormatted(stderr, "error: invalid value for {s}: {s}\n", .{ extra_args[i], @errorName(err) });
                std.process.exit(1);
            }) {}
        }
    }

    // Reject invalid overrides before filesystem, discovery, or interface setup.
    const gossip_port = resolveGossipPort(allocator, extra_args) catch {
        try writeInvalidGossipPort(stderr);
        std.process.exit(1);
    };
    const control_path_env = if (control_path_flag == null) try lib.services.Control.controlPathFromEnv(allocator) else null;
    defer if (control_path_env) |path| allocator.free(path);
    const control_path = control_path_flag orelse control_path_env;
    if (control_path) |path| try lib.services.Control.validateControlPath(path);
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    // Resolve seeds (static + DNS TXT + mDNS)
    const has_discovery = dns_domain.len > 0 or use_mdns;
    if (has_discovery) {
        const resolved = lib.discovery.Seed.resolveSeeds(
            allocator,
            seed_strs[0..seed_str_count],
            dns_domain,
            use_mdns,
        ) catch &.{};
        defer if (resolved.len > 0) allocator.free(resolved);

        for (resolved) |ep| {
            if (seed_count < seed_buf.len) {
                seed_buf[seed_count] = ep;
                seed_count += 1;
            }
        }
    } else {
        // No DNS/mDNS — parse static seeds directly (no allocator); hostnames
        // are resolved through DNS A records.
        for (seed_strs[0..seed_str_count]) |seed_str| {
            if (lib.discovery.Seed.parseOrResolve(seed_str)) |ep| {
                if (seed_count < seed_buf.len) {
                    seed_buf[seed_count] = ep;
                    seed_count += 1;
                }
            } else {
                try writeFormatted(stderr, "warning: ignoring invalid or unresolvable seed '{s}'\n", .{seed_str});
            }
        }
    }

    // Also load seeds from config file (written by `meshguard connect`)
    {
        const seeds_path = std.fs.path.join(allocator, &.{ config_dir, "seeds" }) catch null;
        defer if (seeds_path) |p| allocator.free(p);

        if (seeds_path) |path| {
            const file = std.Io.Dir.openFileAbsolute(zio(), path, .{}) catch null;
            if (file) |f| {
                defer f.close(zio());
                var file_buf: [1024]u8 = undefined;
                const read = readAll(f, &file_buf) catch 0;
                if (read > 0) {
                    // Parse line by line: "host:port\n"
                    var rest: []const u8 = file_buf[0..read];
                    while (rest.len > 0) {
                        const nl = std.mem.indexOfScalar(u8, rest, '\n');
                        const line = if (nl) |n| rest[0..n] else rest;
                        rest = if (nl) |n| rest[n + 1 ..] else rest[rest.len..];
                        const trimmed = std.mem.trimEnd(u8, line, "\r \t");
                        if (trimmed.len == 0) continue;
                        if (lib.discovery.Seed.parseEndpoint(trimmed)) |ep| {
                            if (seed_count < seed_buf.len) {
                                seed_buf[seed_count] = ep;
                                seed_count += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    const kp = Identity.load(allocator, config_dir) catch |err| {
        if (err == error.FileNotFound) {
            try stderr.writeStreamingAll(zio(), "error: no identity found. Run 'meshguard keygen' first.\n");
            std.process.exit(1);
        }
        return err;
    };

    // Derive mesh IP from public key
    const pub_key = try std.crypto.sign.Ed25519.PublicKey.fromBytes(kp.public_key.toBytes());
    const mesh_ip = lib.wireguard.Ip.deriveFromPubkey(pub_key);
    const mesh_ip6 = lib.wireguard.Ip.deriveIpv6FromPubkey(pub_key);
    var ip_str_buf: [15]u8 = undefined;
    const ip_str = lib.wireguard.Ip.formatIp(mesh_ip, &ip_str_buf);
    var ip6_str_buf: [64]u8 = undefined;
    const ip6_str = lib.wireguard.Ip.formatIpv6(mesh_ip6, &ip6_str_buf);

    try stdout.writeStreamingAll(zio(), "meshguard starting...\n");
    try writeFormatted(stdout, "  mesh IP: {s}\n", .{ip_str});
    try writeFormatted(stdout, "  mesh IPv6: {s}/{d}\n", .{ ip6_str, lib.wireguard.Ip.default_mesh_mask6 });
    try writeFormatted(stdout, "  interface: {s}\n", .{if (gossip_only) "none" else if (comptime @import("builtin").target.os.tag == .linux) lib.wireguard.Config.DEFAULT_IFNAME else if (comptime @import("builtin").target.os.tag == .macos) "utun" else if (comptime @import("builtin").target.os.tag == .freebsd) "tun" else "wintun"});

    try writeFormatted(stdout, "  mode: {s}\n", .{if (gossip_only) "gossip-only" else if (use_kernel_wg) "kernel" else "userspace"});

    // Derive a WireGuard X25519 private key from the Ed25519 seed
    // Standard Ed25519→X25519 conversion: SHA-512(seed), take first 32 bytes, clamp
    const sk_bytes = kp.secret_key.seed();
    var hash: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(&sk_bytes, &hash, .{});
    var wg_private_key: [32]u8 = hash[0..32].*;

    // Clamp the key per Curve25519 convention
    wg_private_key[0] &= 248;
    wg_private_key[31] &= 127;
    wg_private_key[31] |= 64;

    // Derive WG public key from clamped private key (X25519 base point mult)
    const wg_public_key = std.crypto.dh.X25519.recoverPublicKey(wg_private_key);

    // Validate trust lists and service policies BEFORE creating network
    // interfaces or binding control sockets, failing closed on I/O errors,
    // empty non-relay trust without --open (P0-10), malformed policies, or
    // incompatible --kernel + services/ policies (P0-14).
    var trust_diag = StartupTrustDiag{};
    var startup_trust = loadStartupTrust(allocator, config_dir, open_mode, relay_flags.relay, &trust_diag) catch |err| {
        if (err == error.EmptyTrustList) {
            try stderr.writeStreamingAll(
                zio(),
                "error: refusing to start with an open mesh: no authorized peers or trusted orgs configured\n" ++
                    "  hint: trust a peer with 'meshguard trust <pubkey>' or an org with 'meshguard trust <org-pubkey> --org'\n" ++
                    "  hint: pass '--open' explicitly to accept all peers without authentication\n",
            );
        } else {
            try writeFormatted(stderr, "error: refusing to start: failed to read {s}: {s}\n", .{ trust_diag.source, @errorName(err) });
        }
        std.process.exit(1);
    };
    defer startup_trust.deinit(allocator);

    const ServicePolicy = lib.services.Policy;
    var policy_diag = ServicePolicy.LoadDiagnostics{};
    var service_filter = loadServiceFilterForUp(config_dir, use_kernel_wg, gossip_only, &policy_diag) catch |err| {
        if (err == error.KernelModeServicePolicyUnsupported) {
            try stderr.writeStreamingAll(
                zio(),
                "error: refusing to start: --kernel WireGuard mode bypasses userspace services/ policies\n" ++
                    "  hint: run in userspace mode (omit --kernel) to enforce services/ policies, or configure nftables/iptables\n",
            );
        } else {
            try writeFormatted(stderr, "error: refusing to start: service policy {f}: {s}\n", .{ &policy_diag, @errorName(err) });
        }
        std.process.exit(1);
    };

    // Setup WireGuard interface (kernel or TUN)
    if (use_kernel_wg and !gossip_only) {
        if (comptime @import("builtin").target.os.tag != .linux) {
            try stderr.writeStreamingAll(zio(), "error: kernel WireGuard mode is only available on Linux\n");
            std.process.exit(1);
        } else {
            // Kernel mode: configure via netlink
            const cfg = lib.wireguard.Config.MeshConfig{
                .private_key = wg_private_key,
                .listen_port = 51830,
                .mesh_ip = mesh_ip,
            };

            lib.wireguard.Config.setup(cfg) catch |err| {
                switch (err) {
                    error.PermissionDenied => try stderr.writeStreamingAll(zio(), "error: permission denied. Run with sudo.\n"),
                    error.InterfaceAlreadyExists => try stderr.writeStreamingAll(zio(), "error: interface mg0 already exists. Run 'meshguard down' first.\n"),
                    error.WireGuardModuleNotLoaded => try stderr.writeStreamingAll(zio(), "error: WireGuard kernel module not loaded. Run 'modprobe wireguard'.\n"),
                    else => try writeFormatted(stderr, "error: failed to create interface: {s}\n", .{@errorName(err)}),
                }
                std.process.exit(1);
            };

            // Assign fd99:6d67::/64 mesh IPv6 address on kernel mg0 interface (P0-3).
            if (lib.wireguard.RtNetlink.getInterfaceIndex(lib.wireguard.Config.DEFAULT_IFNAME)) |ifindex| {
                lib.wireguard.RtNetlink.addAddress6(ifindex, mesh_ip6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                    try writeFormatted(stderr, "warning: failed to set WG IPv6 address: {s}\n", .{@errorName(err)});
                };
            } else |err| {
                try writeFormatted(stderr, "warning: failed to query WG ifindex for IPv6: {s}\n", .{@errorName(err)});
            }
        }
    } else {
        // Userspace mode: create TUN interface and configure IP via rtnetlink
        // TUN creation happens later in the event loop setup
    }

    if (gossip_only) {
        try stdout.writeStreamingAll(zio(), "  interface setup: skipped\n");
    } else {
        try stdout.writeStreamingAll(zio(), "  interface mg0 created and configured\n");
    }

    // Bind gossip UDP socket
    var gossip_socket = blk: {
        if (announce_addr) |ep| {
            // Bind to announced IP for correct source-based routing on multi-homed servers
            break :blk if (ep.addr6) |addr6|
                lib.net.Udp.UdpSocket.bindAddr6(addr6, gossip_port) catch {
                    try stderr.writeStreamingAll(zio(), "error: failed to bind gossip port to announced IPv6 address\n");
                    if (comptime @import("builtin").target.os.tag == .linux) {
                        lib.wireguard.Config.teardown(lib.wireguard.Config.DEFAULT_IFNAME) catch {};
                    }
                    std.process.exit(1);
                }
            else
                lib.net.Udp.UdpSocket.bindAddr(ep.addr, gossip_port) catch {
                    try stderr.writeStreamingAll(zio(), "error: failed to bind gossip port to announced address\n");
                    if (comptime @import("builtin").target.os.tag == .linux) {
                        lib.wireguard.Config.teardown(lib.wireguard.Config.DEFAULT_IFNAME) catch {};
                    }
                    std.process.exit(1);
                };
        } else {
            break :blk lib.net.Udp.UdpSocket.bind(gossip_port) catch {
                try writeFormatted(stderr, "error: failed to bind gossip port {d}\n", .{gossip_port});
                if (comptime @import("builtin").target.os.tag == .linux) {
                    lib.wireguard.Config.teardown(lib.wireguard.Config.DEFAULT_IFNAME) catch {};
                }
                std.process.exit(1);
            };
        }
    };
    defer gossip_socket.close();

    try writeFormatted(stdout, "  gossip port: {d}\n", .{gossip_port});

    // Initialize membership table (15s suspicion timeout for WAN tolerance)
    var membership = lib.discovery.Membership.MembershipTable.init(allocator, 15000);
    defer membership.deinit();

    // Initialize control socket (IPC API)
    var control = try lib.services.Control.ControlSocket.init(
        allocator,
        &membership,
        kp.public_key.toBytes(),
        mesh_ip,
        wg_private_key,
        control_path_flag, // preserve env-path parent creation after early validation
    );
    defer control.deinit(allocator);

    // Create WG event handler context
    var wg_handler_ctx = WgHandlerCtx{
        .stdout = stdout,
        .membership = &membership,
        .socket = &gossip_socket,
        .use_kernel = !gossip_only,
        .control_socket = &control,
        .our_wg_private = wg_private_key,
    };

    // Initialize SWIM protocol
    var swim = lib.discovery.Swim.SwimProtocol.init(
        &membership,
        gossip_socket,
        .{ .gossip_port = gossip_port },
        kp.public_key.toBytes(),
        wg_public_key,
        mesh_ip,
        51830,
        .{
            .ctx = @ptrCast(&wg_handler_ctx),
            .onPeerJoin = &wgOnPeerJoin,
            .onPeerDead = &wgOnPeerDead,
            .onPeerPunched = &wgOnPeerPunched,
            .hasActiveTunnel = &wgHasActiveTunnel,
            .reinitiateHandshake = &wgReinitiate,
            .onAppMessage = &wgOnAppMessage,
        },
    );
    defer swim.deinit();

    // Wire control socket to SWIM datagram sender and tick handler
    control.setSendHandler(&swim, &sendControlDatagram);
    control.setTickHandler(&swim, &tickControlSwim);

    // SWIM-driven handshake retransmit is only needed for the userspace WG data
    // plane; kernel WireGuard retransmits its own, and gossip-only has none.
    swim.retransmit_handshakes = !use_kernel_wg and !gossip_only;
    control.setStopFlag(&swim.running);

    // Start control socket immediately so IPC is available during startup
    control.listen() catch |err| {
        try writeFormatted(stdout, "  control socket: failed ({s})\n", .{@errorName(err)});
        if (control_path != null) {
            if (comptime @import("builtin").target.os.tag == .linux) {
                if (use_kernel_wg and !gossip_only) lib.wireguard.Config.teardown(lib.wireguard.Config.DEFAULT_IFNAME) catch {};
            }
            return err;
        }
    };
    if (control.server != null) {
        try writeFormatted(stdout, "  control socket: {s}\n", .{control.socket_path});
    }

    // Apply validated trust lists (loaded fail-closed before socket/interface setup).
    if (!open_mode) {
        if (startup_trust.authorized_peers.len > 0) {
            for (startup_trust.authorized_peers) |peer| {
                swim.addAuthorizedKey(peer.public_key.toBytes());
            }
            swim.enableTrust();
            try writeFormatted(stdout, "  trust: {d} authorized peer(s)\n", .{startup_trust.authorized_peers.len});
        }

        if (startup_trust.trusted_orgs.len > 0) {
            for (startup_trust.trusted_orgs) |org| {
                swim.addTrustedOrg(org.public_key);
            }
            // Enable trust enforcement when org trust is configured
            if (!swim.enforce_trust) swim.enableTrust();
            try writeFormatted(stdout, "  org trust: {d} trusted org(s)\n", .{startup_trust.trusted_orgs.len});
        }

        if (!swim.enforce_trust) {
            // Only --relay reaches here with empty lists (non-relay failed closed above).
            swim.enableTrust();
            try stdout.writeStreamingAll(zio(), "  trust: closed, no authorized keys or trusted orgs yet (add them, then reload)\n");
        }
    } else {
        try stdout.writeStreamingAll(zio(), "  trust: OPEN (accepting all peers)\n");
    }

    trust_reload = .{
        .allocator = allocator,
        .config_dir = config_dir,
        .stdout = stdout,
        .service_filter = if (!gossip_only) &service_filter else null,
        .use_kernel_wg = use_kernel_wg and !gossip_only,
        .open_mode = open_mode,
    };
    swim.reload_hook = .{ .ctx = &trust_reload, .run = TrustReload.run };
    control.reload_flag = &swim.reload_requested;

    if (service_filter.global != null or service_filter.peer_count > 0 or service_filter.org_count > 0) {
        try writeFormatted(stdout, "  services: {d} peer, {d} org, {s} global, default={s}\n", .{
            @as(usize, service_filter.peer_count),
            @as(usize, service_filter.org_count),
            if (service_filter.global != null) @as([]const u8, "yes") else @as([]const u8, "no"),
            if (service_filter.default_action == .allow) @as([]const u8, "allow") else @as([]const u8, "deny"),
        });
    }

    // Advertise our WireGuard key under our own signature. Daemon keys are
    // also derivable from the identity, but signing keeps one rule for all.
    const kp_signer = std.crypto.sign.Ed25519.KeyPair.fromSecretKey(kp.secret_key) catch {
        try stderr.writeStreamingAll(zio(), "error: invalid identity key\n");
        std.process.exit(1);
    };
    swim.setWgBinding(lib.identity.Binding.sign(kp_signer, wg_public_key) catch {
        try stderr.writeStreamingAll(zio(), "error: failed to sign WireGuard binding\n");
        std.process.exit(1);
    });

    // Relay core: forwards sealed frames only for authenticated senders.
    var relay_core = lib.relay.Core.RelayCore.init(allocator, relay_flags.config(), wg_private_key, wg_public_key, swim.relayAdmission(), 0) catch |err| {
        try writeFormatted(stderr, "error: failed to allocate relay core: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    defer relay_core.deinit();
    swim.relay_core = &relay_core;
    swim.forwarding = if (relay_flags.relay) .authenticated else .endpoint_match;
    if (relay_flags.relay) {
        // A relay absorbs bursts from many clients on one socket: queue them.
        if (gossip_socket.setBufferSizes(8 * 1024 * 1024)) |bytes| {
            try writeFormatted(stdout, "  relay socket buffers: {d} KiB\n", .{bytes / 1024});
        }
    } else if (!gossip_only) {
        // Tunnel data plane: 4 MiB socket buffers prevent GRO/GSO burst drops and TCP retransmits.
        if (gossip_socket.setBufferSizes(4 * 1024 * 1024)) |bytes| {
            try writeFormatted(stdout, "  tunnel socket buffers: {d} KiB\n", .{bytes / 1024});
        }
    }
    swim.opaque_relay = relay_flags.opaque_relay;
    swim.delivery_status = relay_flags.delivery_status;
    if (relay_flags.reply_pps) |n| {
        swim.config.reply_pps = n;
        swim.config.reply_burst = @max(10, n / 5);
    }
    control.relay_core = &relay_core;
    control.relay_forwarding = @tagName(swim.forwarding);
    try writeFormatted(stdout, "  relay: {s}{s}, up to {d} clients\n", .{
        if (relay_flags.relay) @as([]const u8, "authenticated forwarding") else @as([]const u8, "forwarding for known endpoints"),
        if (relay_flags.opaque_relay) @as([]const u8, ", opaque") else @as([]const u8, ""),
        relay_core.config.max_clients,
    });

    // Load our own org certificate (if present)
    const cert_path = try std.fs.path.join(allocator, &.{ config_dir, "node.cert" });
    defer allocator.free(cert_path);
    if (lib.identity.Org.loadCertificate(allocator, cert_path)) |cert| {
        var cert_wire: [lib.protocol.Messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
        cert.serialize(&cert_wire);
        swim.setOrgCert(cert_wire);
        try writeFormatted(stdout, "  org cert: {s} (org member)\n", .{cert.getName()});
    } else |_| {}

    for (startup_trust.org_revocations) |rev| {
        swim.queueOrgCertRevoke(rev);
    }
    if (startup_trust.org_revocations.len > 0) {
        try writeFormatted(stdout, "  org revocations: {d} pending broadcast(s)\n", .{startup_trust.org_revocations.len});
    }

    // Determine public endpoint: --announce overrides STUN
    if (announce_addr) |addr| {
        var announced_ep = addr;
        announced_ep.port = gossip_port;
        swim.setPublicEndpoint(announced_ep, .public);
        var ann_ip_buf: [64]u8 = undefined;
        try writeFormatted(stdout, "  announced endpoint: {s}\n", .{announced_ep.format(&ann_ip_buf)});
    } else {
        // Run STUN to discover our public endpoint and NAT type
        const Stun = lib.nat.Stun;
        var stun_server_buf: [Stun.MAX_CONFIGURED_STUN_SERVERS]Stun.StunServer = undefined;
        const stun_servers = configuredStunServers(&stun_server_buf);
        try stdout.writeStreamingAll(zio(), "  discovering public endpoint (STUN)...\n");
        const stun_result = Stun.discover(&gossip_socket, gossip_port, stun_servers);
        swim.setPublicEndpoint(
            if (stun_result.nat_type != .unknown) messages.Endpoint{ .addr = stun_result.external.addr, .port = stun_result.external.port } else null,
            stun_result.nat_type,
        );
        switch (stun_result.nat_type) {
            .public => {
                var pub_ip_buf: [15]u8 = undefined;
                const pub_ip = lib.wireguard.Ip.formatIp(stun_result.external.addr, &pub_ip_buf);
                try writeFormatted(stdout, "  public endpoint: {s}:{d} (no NAT)\n", .{ pub_ip, stun_result.external.port });
            },
            .cone, .symmetric => {
                var pub_ip_buf: [15]u8 = undefined;
                const pub_ip = lib.wireguard.Ip.formatIp(stun_result.external.addr, &pub_ip_buf);
                const nat_type_str = if (stun_result.nat_type == .cone) "cone" else "symmetric";
                try writeFormatted(stdout, "  public endpoint: {s}:{d} (behind NAT, {s})\n", .{ pub_ip, stun_result.external.port, nat_type_str });

                // Try UPnP port forwarding (skip in gossip-only mode to avoid 5s SSDP timeout on cloud VMs)
                if (!gossip_only) {
                    try stdout.writeStreamingAll(zio(), "  trying UPnP port forwarding...\n");
                    const UPnP = lib.nat.UPnP;
                    if (UPnP.addPortMapping(gossip_port, gossip_port, "meshguard", 3600)) |upnp_result| {
                        // SECURITY: the gateway's external address is trusted only when it
                        // agrees with what STUN observed (or the gateway reported none). A
                        // rogue SSDP responder on the LAN could otherwise choose the address
                        // every peer sends our traffic to, and a disagreement also means a
                        // second NAT sits in front of the router, so the mapping would not
                        // make us reachable anyway.
                        const upnp_ip = upnp_result.external_ip;
                        const upnp_unset = upnp_ip[0] == 0 and upnp_ip[1] == 0;
                        var upnp_ip_buf: [15]u8 = undefined;
                        if (upnp_unset or std.mem.eql(u8, &upnp_ip, &stun_result.external.addr)) {
                            const ip_text = lib.wireguard.Ip.formatIp(stun_result.external.addr, &upnp_ip_buf);
                            try writeFormatted(stdout, "  ✓ UPnP: port {d} forwarded (external IP: {s})\n", .{ gossip_port, ip_text });
                            // Update public endpoint — UPnP makes us directly reachable
                            swim.setPublicEndpoint(
                                messages.Endpoint{ .addr = stun_result.external.addr, .port = gossip_port },
                                .public,
                            );
                        } else {
                            const ip_text = lib.wireguard.Ip.formatIp(upnp_ip, &upnp_ip_buf);
                            try writeFormatted(stdout, "  UPnP: router reports external IP {s}, which differs from the STUN result; keeping the STUN endpoint (will use hole punching)\n", .{ip_text});
                        }
                    } else |upnp_err| {
                        try writeFormatted(stdout, "  UPnP: {s} (will use hole punching)\n", .{@errorName(upnp_err)});
                    }
                }
            },
            .unknown => try stdout.writeStreamingAll(zio(), "  STUN: could not determine public endpoint\n"),
        }
    }

    // Seed initial peers
    if (seed_count > 0) {
        try writeFormatted(stdout, "  seeds: {d} peer(s)\n", .{seed_count});
        swim.seedPeers(seed_buf[0..seed_count]);
    }

    // Install SIGINT/SIGTERM handler for clean shutdown
    const swim_ptr = &swim;
    installSignalHandler(swim_ptr);

    // Run event loop
    if (gossip_only) {
        try stdout.writeStreamingAll(zio(), "meshguard is running (gossip-only seed mode). Press Ctrl+C to stop.\n");
        gossipOnlyEventLoop(&swim, &control) catch |err| {
            try writeFormatted(stderr, "error: gossip-only loop failed: {s}\n", .{@errorName(err)});
        };
    } else if (use_kernel_wg) {
        // Kernel mode: multiplex SWIM gossip, control socket (status/down/reload), and SIGHUP (P0-14)
        try stdout.writeStreamingAll(zio(), "meshguard is running (kernel WG mode). Press Ctrl+C to stop.\n");
        kernelEventLoop(&swim, &control) catch |err| {
            try writeFormatted(stderr, "error: gossip loop failed: {s}\n", .{@errorName(err)});
        };
    } else {
        // Userspace mode: multiplexed event loop with TUN
        try stdout.writeStreamingAll(zio(), "meshguard is running (userspace WG mode). Press Ctrl+C to stop.\n");

        var wg_device = lib.wireguard.Device.WgDevice.init(wg_private_key, wg_public_key);
        wg_handler_ctx.wg_device = &wg_device;
        wg_handler_ctx.use_kernel = false;

        if (comptime @import("builtin").target.os.tag == .linux) {
            // ─── Linux: TUN device + rtnetlink + multiplexed event loop ───
            var tun_dev = lib.net.Tun.TunDevice.open("mg0") catch |err| {
                try writeFormatted(stderr, "error: failed to open TUN device: {s}\n", .{@errorName(err)});
                try stderr.writeStreamingAll(zio(), "  hint: run with sudo or set CAP_NET_ADMIN\n");
                std.process.exit(1);
            };
            defer tun_dev.close();

            const ifindex = lib.wireguard.RtNetlink.getInterfaceIndex("mg0") catch |err| {
                try writeFormatted(stderr, "error: failed to get TUN ifindex: {s}\n", .{@errorName(err)});
                std.process.exit(1);
            };
            lib.wireguard.RtNetlink.addAddress(ifindex, mesh_ip, 16) catch |err| {
                try writeFormatted(stderr, "error: failed to set TUN IP: {s}\n", .{@errorName(err)});
            };
            lib.wireguard.RtNetlink.addAddress6(ifindex, mesh_ip6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                try writeFormatted(stderr, "warning: failed to set TUN IPv6: {s}\n", .{@errorName(err)});
            };
            lib.wireguard.RtNetlink.setInterfaceUp(ifindex, true) catch |err| {
                try writeFormatted(stderr, "error: failed to bring up TUN: {s}\n", .{@errorName(err)});
            };
            tun_dev.setMtu(1420) catch |err| {
                try writeFormatted(stderr, "warning: failed to set MTU: {s}\n", .{@errorName(err)});
            };
            lib.wireguard.RtNetlink.addRoute(ifindex, .{ 10, 99, 0, 0 }, 16) catch |err| {
                try writeFormatted(stderr, "warning: failed to add mesh route: {s}\n", .{@errorName(err)});
            };
            lib.wireguard.RtNetlink.addRoute6(ifindex, lib.wireguard.Ip.default_mesh_network6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                try writeFormatted(stderr, "warning: failed to add mesh IPv6 route: {s}\n", .{@errorName(err)});
            };

            try writeFormatted(stdout, "  TUN device: {s} (fd={d}, mtu=1420)\n", .{ tun_dev.getName(), tun_dev.fd });

            tun_dev.enableOffload();
            if (tun_dev.vnet_hdr) {
                try stdout.writeStreamingAll(zio(), "  GSO/GRO offloads: enabled (IFF_VNET_HDR)\n");
            } else {
                try stdout.writeStreamingAll(zio(), "  GSO/GRO offloads: disabled (fallback to single-packet)\n");
            }

            userspaceEventLoop(&swim, &wg_device, &gossip_socket, tun_dev, stdout, encrypt_workers, &service_filter, &control) catch |err| {
                try writeFormatted(stderr, "error: event loop failed: {s}\n", .{@errorName(err)});
            };
        } else if (comptime @import("builtin").target.os.tag == .windows) {
            // ─── Windows: Wintun adapter + netsh config + simplified event loop ───
            const WintunDev = lib.net.Wintun.WintunDevice;
            const WinCfg = lib.net.WinCfg;

            var tun_dev = WintunDev.open("meshguard") catch |err| {
                try writeFormatted(stderr, "error: failed to open Wintun adapter: {s}\n", .{@errorName(err)});
                try stderr.writeStreamingAll(zio(), "  hint: ensure wintun.dll is in the same directory as meshguard.exe\n");
                try stderr.writeStreamingAll(zio(), "  hint: run as Administrator\n");
                std.process.exit(1);
            };
            defer tun_dev.close();

            try writeFormatted(stdout, "  Wintun adapter: {s}\n", .{tun_dev.getName()});

            // Configure IP address via netsh
            WinCfg.setAdapterIp(allocator, tun_dev.getName(), mesh_ip, 16) catch |err| {
                try writeFormatted(stderr, "warning: failed to set adapter IP: {s}\n", .{@errorName(err)});
            };
            WinCfg.setAdapterIp6(allocator, tun_dev.getName(), mesh_ip6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                try writeFormatted(stderr, "warning: failed to set adapter IPv6: {s}\n", .{@errorName(err)});
            };

            // Set MTU
            WinCfg.setMtu(allocator, tun_dev.getName(), 1420) catch |err| {
                try writeFormatted(stderr, "warning: failed to set MTU: {s}\n", .{@errorName(err)});
            };

            // Add mesh subnet route
            WinCfg.addRoute(allocator, tun_dev.getName(), .{ 10, 99, 0, 0 }, 16) catch |err| {
                try writeFormatted(stderr, "warning: failed to add mesh route: {s}\n", .{@errorName(err)});
            };
            WinCfg.addRoute6(allocator, tun_dev.getName(), lib.wireguard.Ip.default_mesh_network6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                try writeFormatted(stderr, "warning: failed to add mesh IPv6 route: {s}\n", .{@errorName(err)});
            };

            try writeFormatted(stdout, "  mesh IP: {d}.{d}.{d}.{d}/16 (mtu=1420)\n", .{
                mesh_ip[0], mesh_ip[1], mesh_ip[2], mesh_ip[3],
            });

            // Simplified event loop: alternate between TUN reads and UDP gossip
            windowsEventLoop(&swim, &wg_device, &gossip_socket, &tun_dev, stdout, &service_filter, &control) catch |err| {
                try writeFormatted(stderr, "error: event loop failed: {s}\n", .{@errorName(err)});
            };
        } else if (comptime @import("builtin").target.os.tag == .macos) {
            // ─── macOS: utun device + ifconfig/route config + simplified event loop ───
            const DarwinCfg = lib.net.DarwinCfg;

            var tun_dev = lib.net.Tun.TunDevice.open("utun") catch |err| {
                try writeFormatted(stderr, "error: failed to open utun device: {s}\n", .{@errorName(err)});
                try stderr.writeStreamingAll(zio(), "  hint: run with sudo\n");
                std.process.exit(1);
            };
            defer tun_dev.close();

            try writeFormatted(stdout, "  TUN device: {s} (fd={d})\n", .{ tun_dev.getName(), tun_dev.fd });

            // Configure IP address and routing
            DarwinCfg.setInterfaceIp(allocator, tun_dev.getName(), mesh_ip, 16) catch |err| {
                try writeFormatted(stderr, "warning: failed to set interface IP: {s}\n", .{@errorName(err)});
            };
            DarwinCfg.setInterfaceIp6(allocator, tun_dev.getName(), mesh_ip6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                try writeFormatted(stderr, "warning: failed to set interface IPv6: {s}\n", .{@errorName(err)});
            };
            DarwinCfg.setInterfaceUp(allocator, tun_dev.getName()) catch |err| {
                try writeFormatted(stderr, "warning: failed to bring up interface: {s}\n", .{@errorName(err)});
            };
            tun_dev.setMtu(1420) catch |err| {
                try writeFormatted(stderr, "warning: failed to set MTU: {s}\n", .{@errorName(err)});
            };
            DarwinCfg.addRoute(allocator, tun_dev.getName(), .{ 10, 99, 0, 0 }, 16) catch |err| {
                try writeFormatted(stderr, "warning: failed to add mesh route: {s}\n", .{@errorName(err)});
            };
            DarwinCfg.addRoute6(allocator, tun_dev.getName(), lib.wireguard.Ip.default_mesh_network6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                try writeFormatted(stderr, "warning: failed to add mesh IPv6 route: {s}\n", .{@errorName(err)});
            };

            try writeFormatted(stdout, "  mesh IP: {d}.{d}.{d}.{d}/16 (mtu=1420)\n", .{
                mesh_ip[0], mesh_ip[1], mesh_ip[2], mesh_ip[3],
            });

            // Set TUN fd to non-blocking for the event loop
            tun_dev.setNonBlocking() catch |err| {
                try writeFormatted(stderr, "warning: failed to set TUN non-blocking: {s}\n", .{@errorName(err)});
            };

            try stdout.writeStreamingAll(zio(), "  GSO/GRO offloads: not available (macOS)\n");

            // Run the macOS event loop (simplified, similar to Windows)
            macosEventLoop(&swim, &wg_device, &gossip_socket, &tun_dev, stdout, &service_filter, &control) catch |err| {
                try writeFormatted(stderr, "error: event loop failed: {s}\n", .{@errorName(err)});
            };
        } else if (comptime @import("builtin").target.os.tag == .freebsd) {
            // ─── FreeBSD: tun(4) device + ifconfig/route config + poll-based event loop ───
            const FreeBsdCfg = lib.net.FreeBsdCfg;

            var tun_dev = lib.net.Tun.TunDevice.open("tun") catch |err| {
                try writeFormatted(stderr, "error: failed to open tun device: {s}\n", .{@errorName(err)});
                try stderr.writeStreamingAll(zio(), "  hint: run with sudo or ensure /dev/tun is accessible\n");
                std.process.exit(1);
            };
            defer tun_dev.close();

            try writeFormatted(stdout, "  TUN device: {s} (fd={d})\n", .{ tun_dev.getName(), tun_dev.fd });

            // Configure IP address and routing
            FreeBsdCfg.setInterfaceIp(allocator, tun_dev.getName(), mesh_ip, 16) catch |err| {
                try writeFormatted(stderr, "warning: failed to set interface IP: {s}\n", .{@errorName(err)});
            };
            FreeBsdCfg.setInterfaceIp6(allocator, tun_dev.getName(), mesh_ip6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                try writeFormatted(stderr, "warning: failed to set interface IPv6: {s}\n", .{@errorName(err)});
            };
            FreeBsdCfg.setInterfaceUp(allocator, tun_dev.getName()) catch |err| {
                try writeFormatted(stderr, "warning: failed to bring up interface: {s}\n", .{@errorName(err)});
            };
            FreeBsdCfg.setMtu(allocator, tun_dev.getName(), 1420) catch |err| {
                try writeFormatted(stderr, "warning: failed to set MTU: {s}\n", .{@errorName(err)});
            };
            FreeBsdCfg.addRoute(allocator, tun_dev.getName(), .{ 10, 99, 0, 0 }, 16) catch |err| {
                try writeFormatted(stderr, "warning: failed to add mesh route: {s}\n", .{@errorName(err)});
            };
            FreeBsdCfg.addRoute6(allocator, tun_dev.getName(), lib.wireguard.Ip.default_mesh_network6, lib.wireguard.Ip.default_mesh_mask6) catch |err| {
                try writeFormatted(stderr, "warning: failed to add mesh IPv6 route: {s}\n", .{@errorName(err)});
            };

            try writeFormatted(stdout, "  mesh IP: {d}.{d}.{d}.{d}/16 (mtu=1420)\n", .{
                mesh_ip[0], mesh_ip[1], mesh_ip[2], mesh_ip[3],
            });

            // Set TUN fd to non-blocking for the event loop
            tun_dev.setNonBlocking() catch |err| {
                try writeFormatted(stderr, "warning: failed to set TUN non-blocking: {s}\n", .{@errorName(err)});
            };

            try stdout.writeStreamingAll(zio(), "  GSO/GRO offloads: not available (FreeBSD)\n");

            // Reuse macOS event loop — both are BSD with poll-based TunDevice API
            macosEventLoop(&swim, &wg_device, &gossip_socket, &tun_dev, stdout, &service_filter, &control) catch |err| {
                try writeFormatted(stderr, "error: event loop failed: {s}\n", .{@errorName(err)});
            };
        } else {
            try stderr.writeStreamingAll(zio(), "error: unsupported platform for userspace WireGuard mode\n");
            std.process.exit(1);
        }
    }

    // Send leave announcement safely from the main thread (covers kernel mode)
    swim.broadcastLeave();

    // Cleanup
    try stdout.writeStreamingAll(zio(), "\nmeshguard stopping...\n");
    if (use_kernel_wg) {
        if (comptime @import("builtin").target.os.tag == .linux) {
            lib.wireguard.Config.teardown(lib.wireguard.Config.DEFAULT_IFNAME) catch {};
        }
    }
    try stdout.writeStreamingAll(zio(), "meshguard stopped.\n");
}

// ─── Coordinated Punch (meshguard connect) ───

fn cmdConnect(allocator: std.mem.Allocator, extra_args: []const []const u8) !void {
    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    const stdout = getStdOut();
    const stderr = getStdErr();
    const CoordinatedPunch = lib.nat.CoordinatedPunch;
    const Stun = lib.nat.Stun;

    // Parse subcommand
    var mode: enum { generate, join } = .generate;
    var join_token_arg: ?[]const u8 = null;
    var punch_delay_min: u64 = 1; // default: 1 minute

    {
        var i: usize = 0;
        while (i < extra_args.len) : (i += 1) {
            if (std.mem.eql(u8, extra_args[i], "--generate")) {
                mode = .generate;
            } else if (std.mem.eql(u8, extra_args[i], "--join") and i + 1 < extra_args.len) {
                mode = .join;
                i += 1;
                join_token_arg = extra_args[i];
            } else if (std.mem.eql(u8, extra_args[i], "--in") and i + 1 < extra_args.len) {
                i += 1;
                // The joiner refuses punch times more than MAX_PUNCH_FUTURE_SECS ahead,
                // so the delay is bounded to what a peer will accept.
                const max_delay_min = CoordinatedPunch.MAX_PUNCH_FUTURE_SECS / 60;
                punch_delay_min = std.fmt.parseInt(u64, extra_args[i], 10) catch 0;
                if (punch_delay_min < 1 or punch_delay_min > max_delay_min) {
                    try writeFormatted(getStdErr(), "error: --in must be a whole number of minutes from 1 to {d}\n", .{max_delay_min});
                    std.process.exit(1);
                }
            } else if (std.mem.eql(u8, extra_args[i], "--help") or std.mem.eql(u8, extra_args[i], "-h")) {
                try stdout.writeStreamingAll(zio(),
                    \\meshguard connect — Direct peer connection via token exchange
                    \\
                    \\USAGE:
                    \\  meshguard connect --generate [--in <minutes>]
                    \\  meshguard connect --join <mg://token>
                    \\
                    \\FLOW:
                    \\  1. Initiator runs --generate, shares mg:// token with peer
                    \\  2. Peer runs --join <token>, shares response token back
                    \\  3. Initiator pastes response token
                    \\  4. Both sides punch simultaneously (NTP-synced)
                    \\
                    \\OPTIONS:
                    \\  --in <minutes>  Punch delay (default: 1 minute)
                    \\
                );
                return;
            }
        }
    }

    // Load identity
    const kp = Identity.load(allocator, config_dir) catch |err| {
        if (err == error.FileNotFound) {
            try stderr.writeStreamingAll(zio(), "error: no identity found. Run 'meshguard keygen' first.\n");
            std.process.exit(1);
        }
        return err;
    };

    // Derive WG keys (same as cmdUp)
    const sk_bytes = kp.secret_key.seed();
    var hash: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(&sk_bytes, &hash, .{});
    var wg_private_key: [32]u8 = hash[0..32].*;
    wg_private_key[0] &= 248;
    wg_private_key[31] &= 127;
    wg_private_key[31] |= 64;
    const wg_public_key = std.crypto.dh.X25519.recoverPublicKey(wg_private_key);

    // Derive mesh IP
    const mesh_ip = lib.wireguard.Ip.deriveFromPubkey(kp.public_key);

    // Must use the same gossip port the daemon will bind to,
    // so the NAT hole punched here stays valid after restart.
    const gossip_port = resolveGossipPort(allocator, extra_args) catch {
        try writeInvalidGossipPort(stderr);
        std.process.exit(1);
    };

    // Stop running service first (otherwise we can't bind the port)
    // Only relevant on Linux where systemd may be managing the service.
    if (comptime @import("builtin").target.os.tag == .linux) {
        const was_running = blk: {
            const stat = std.Io.Dir.openFileAbsolute(zio(), "/etc/systemd/system/meshguard.service", .{}) catch break :blk false;
            stat.close(zio());
            // Check if service is active
            const term = spawnAndWaitChild(.{
                .argv = &.{ "systemctl", "is-active", "--quiet", "meshguard" },
                .stderr = .ignore,
                .stdout = .ignore,
            }) catch break :blk false;
            break :blk childExitedSuccessfully(term);
        };

        if (was_running) {
            try stdout.writeStreamingAll(zio(), "  stopping meshguard service (need gossip port)...\n");
            _ = spawnAndWaitChild(.{
                .argv = &.{ "systemctl", "stop", "meshguard" },
                .stderr = .ignore,
                .stdout = .ignore,
            }) catch {};
            // Brief pause for port to be released
            sleepNs(std.time.ns_per_s);
        }
    }

    // Bind to the gossip port (same port meshguard up will use)
    var socket = lib.net.Udp.UdpSocket.bind(gossip_port) catch {
        try writeFormatted(stderr, "error: failed to bind gossip port {d}\n", .{gossip_port});
        try stderr.writeStreamingAll(zio(), "  hint: is meshguard already running? Stop it first.\n");
        std.process.exit(1);
    };
    defer socket.close();

    // STUN discovery
    var stun_server_buf: [Stun.MAX_CONFIGURED_STUN_SERVERS]Stun.StunServer = undefined;
    const stun_servers = configuredStunServers(&stun_server_buf);
    try stdout.writeStreamingAll(zio(), "  discovering public endpoint (STUN)...\n");
    const stun_result = Stun.discover(&socket, gossip_port, stun_servers);
    if (stun_result.nat_type == .unknown) {
        try stderr.writeStreamingAll(zio(), "error: STUN failed — could not determine public endpoint\n");
        try stderr.writeStreamingAll(zio(), "  hint: check internet connectivity or firewall\n");
        std.process.exit(1);
    }

    var pub_ip_buf: [15]u8 = undefined;
    const pub_ip = lib.wireguard.Ip.formatIp(stun_result.external.addr, &pub_ip_buf);
    const nat_label: []const u8 = switch (stun_result.nat_type) {
        .public => "no NAT",
        .cone => "cone NAT",
        .symmetric => "symmetric NAT",
        .unknown => "unknown",
    };
    try writeFormatted(stdout, "  public endpoint: {s}:{d} ({s})\n", .{ pub_ip, stun_result.external.port, nat_label });

    if (stun_result.nat_type == .symmetric) {
        try stderr.writeStreamingAll(zio(), "warning: symmetric NAT detected — coordinated punch may fail\n");
    }

    // Get synchronized time
    try stdout.writeStreamingAll(zio(), "  syncing time (NTP)...\n");
    const ntp_time = CoordinatedPunch.currentTimeSecs();

    // Pick STUN server used (for token)
    const stun_server = stun_result.server orelse stun_servers[0];

    switch (mode) {
        .generate => {
            // ── Initiator flow ──
            try stdout.writeStreamingAll(zio(), "\n── Coordinated Punch (initiator) ──\n\n");

            const punch_time = ntp_time + (punch_delay_min * 60);

            // Generate nonce
            var nonce: [8]u8 = undefined;
            zio().random(&nonce);

            // Build token
            var token = CoordinatedPunch.Token{
                .pubkey = kp.public_key.toBytes(),
                .wg_pubkey = wg_public_key,
                .stun_addr = stun_result.external.addr,
                .stun_port = stun_result.external.port,
                .mesh_ip = mesh_ip,
                .punch_time = punch_time,
                .nonce = nonce,
                .stun_server = stun_server.host,
                .stun_server_port = stun_server.port,
                .nat_type = @backingInt(stun_result.nat_type),
                .signature = .{ 0, 0, 0, 0, 0, 0 },
            };
            CoordinatedPunch.signTokenHash(&token);

            // Encode and print
            var uri_buf: [156]u8 = undefined;
            const uri = CoordinatedPunch.encodeTokenUri(&token, &uri_buf);

            var mesh_ip_buf: [15]u8 = undefined;
            const mesh_ip_str = lib.wireguard.Ip.formatIp(mesh_ip, &mesh_ip_buf);

            try writeFormatted(stdout, "  your mesh IP: {s}\n", .{mesh_ip_str});
            try writeFormatted(stdout, "  punch in: {d} minute(s)\n\n", .{punch_delay_min});
            try stdout.writeStreamingAll(zio(), "Send this command to your peer:\n\n  meshguard connect --join ");
            try stdout.writeStreamingAll(zio(), uri);
            try stdout.writeStreamingAll(zio(), "\n\n");
            try stdout.writeStreamingAll(zio(), "Paste peer's response token: ");

            // Read peer's response token from stdin
            const stdin = std.Io.File.stdin();
            var input_buf: [256]u8 = undefined;
            const input_len = readSome(stdin, &input_buf) catch {
                try stderr.writeStreamingAll(zio(), "\nerror: failed to read stdin\n");
                std.process.exit(1);
            };
            if (input_len == 0) {
                try stderr.writeStreamingAll(zio(), "\nerror: no input received\n");
                std.process.exit(1);
            }
            const peer_uri = std.mem.trimEnd(u8, input_buf[0..input_len], "\n\r \t");

            // Decode peer's token
            const peer_token = CoordinatedPunch.decodeTokenUri(peer_uri) catch {
                try stderr.writeStreamingAll(zio(), "error: invalid peer token\n");
                std.process.exit(1);
            };

            var peer_ip_buf: [15]u8 = undefined;
            const peer_ip = lib.wireguard.Ip.formatIp(peer_token.mesh_ip, &peer_ip_buf);
            var peer_ep_buf: [15]u8 = undefined;
            const peer_ep = lib.wireguard.Ip.formatIp(peer_token.stun_addr, &peer_ep_buf);
            try writeFormatted(stdout, "\n  peer: {s} at {s}:{d}\n", .{ peer_ip, peer_ep, peer_token.stun_port });

            // Run punch loop
            const result = CoordinatedPunch.runPunchLoop(
                &socket,
                kp.public_key.toBytes(),
                nonce,
                peer_token.nonce,
                peer_token.pubkey,
                peer_token.stun_addr,
                peer_token.stun_port,
                punch_time,
                stun_server,
                stdout,
            );

            if (result) |punch| {
                try finalizePunch(allocator, config_dir, stdout, stderr, punch, peer_token);
            } else {
                try stderr.writeStreamingAll(zio(), "\n  ✗ punch failed after 3 attempts\n");
                try stderr.writeStreamingAll(zio(), "  hint: ensure both peers are running and behind cone NAT\n");
                std.process.exit(1);
            }
        },
        .join => {
            // ── Joiner flow ──
            const peer_uri = join_token_arg orelse {
                try stderr.writeStreamingAll(zio(), "error: --join requires a mg:// token\n");
                std.process.exit(1);
            };

            const peer_token = CoordinatedPunch.decodeTokenUri(peer_uri) catch {
                try stderr.writeStreamingAll(zio(), "error: invalid token\n");
                std.process.exit(1);
            };
            // Never wait on an unbounded, peer-supplied punch time.
            CoordinatedPunch.checkPunchTime(peer_token.punch_time) catch |err| {
                try writeFormatted(stderr, "error: token punch time rejected ({s}): it must be at most {d}s ahead of or {d}s behind the local clock\n", .{ @errorName(err), CoordinatedPunch.MAX_PUNCH_FUTURE_SECS, CoordinatedPunch.MAX_PUNCH_PAST_SECS });
                std.process.exit(1);
            };

            try stdout.writeStreamingAll(zio(), "\n── Coordinated Punch (joiner) ──\n\n");

            var peer_ip_buf: [15]u8 = undefined;
            const peer_ip = lib.wireguard.Ip.formatIp(peer_token.mesh_ip, &peer_ip_buf);
            var peer_ep_buf: [15]u8 = undefined;
            const peer_ep = lib.wireguard.Ip.formatIp(peer_token.stun_addr, &peer_ep_buf);
            try writeFormatted(stdout, "  peer: {s} at {s}:{d}\n", .{ peer_ip, peer_ep, peer_token.stun_port });

            // Use same punch_time from initiator's token
            const punch_time = peer_token.punch_time;

            // Generate our nonce
            var nonce: [8]u8 = undefined;
            zio().random(&nonce);

            // Build response token
            var response_token = CoordinatedPunch.Token{
                .pubkey = kp.public_key.toBytes(),
                .wg_pubkey = wg_public_key,
                .stun_addr = stun_result.external.addr,
                .stun_port = stun_result.external.port,
                .mesh_ip = mesh_ip,
                .punch_time = punch_time,
                .nonce = nonce,
                .stun_server = stun_server.host,
                .stun_server_port = stun_server.port,
                .nat_type = @backingInt(stun_result.nat_type),
                .signature = .{ 0, 0, 0, 0, 0, 0 },
            };
            CoordinatedPunch.signTokenHash(&response_token);

            var uri_buf: [156]u8 = undefined;
            const uri = CoordinatedPunch.encodeTokenUri(&response_token, &uri_buf);

            try stdout.writeStreamingAll(zio(), "\nPaste this response token on your peer's terminal:\n\n  ");
            try stdout.writeStreamingAll(zio(), uri);
            try stdout.writeStreamingAll(zio(), "\n\n");

            const secs_until = if (punch_time > ntp_time) punch_time - ntp_time else 0;
            try writeFormatted(stdout, "  punch in ~{d}s — waiting...\n", .{secs_until});

            // Run punch loop
            const result = CoordinatedPunch.runPunchLoop(
                &socket,
                kp.public_key.toBytes(),
                nonce,
                peer_token.nonce,
                peer_token.pubkey,
                peer_token.stun_addr,
                peer_token.stun_port,
                punch_time,
                stun_server,
                stdout,
            );

            if (result) |punch| {
                try finalizePunch(allocator, config_dir, stdout, stderr, punch, peer_token);
            } else {
                try stderr.writeStreamingAll(zio(), "\n  ✗ punch failed after 3 attempts\n");
                try stderr.writeStreamingAll(zio(), "  hint: ensure both peers are running and behind cone NAT\n");
                std.process.exit(1);
            }
        },
    }
}

/// Post-punch: auto-trust peer, save seed, offer systemd restart.
fn finalizePunch(
    allocator: std.mem.Allocator,
    config_dir: []const u8,
    stdout: std.Io.File,
    stderr: std.Io.File,
    punch: lib.nat.CoordinatedPunch.PunchResult,
    peer_token: lib.nat.CoordinatedPunch.Token,
) !void {
    var peer_ep_buf: [21]u8 = undefined;
    const peer_ep = std.fmt.bufPrint(&peer_ep_buf, "{d}.{d}.{d}.{d}:{d}", .{
        punch.peer_addr[0], punch.peer_addr[1], punch.peer_addr[2], punch.peer_addr[3],
        punch.peer_port,
    }) catch "?";

    var peer_mesh_buf: [15]u8 = undefined;
    const peer_mesh = lib.wireguard.Ip.formatIp(peer_token.mesh_ip, &peer_mesh_buf);

    try stdout.writeStreamingAll(zio(), "\n  ✓ Direct connection established!\n");
    try writeFormatted(stdout, "    peer: {s}\n", .{peer_mesh});
    try writeFormatted(stdout, "    endpoint: {s}\n\n", .{peer_ep});

    // Auto-trust the peer
    const b64 = std.base64.standard.Encoder;
    var pk_b64_buf: [44]u8 = undefined;
    _ = b64.encode(&pk_b64_buf, &peer_token.pubkey);

    lib.identity.Trust.addAuthorizedKey(allocator, config_dir, &pk_b64_buf, "punch-peer") catch |err| {
        try writeFormatted(stderr, "  warning: could not auto-trust peer: {s}\n", .{@errorName(err)});
    };
    try stdout.writeStreamingAll(zio(), "  peer trusted (auto-added to authorized keys)\n");

    // Save punched endpoint as seed
    lib.nat.CoordinatedPunch.savePunchedSeed(allocator, config_dir, punch.peer_addr, punch.peer_port) catch |err| {
        try writeFormatted(stderr, "  warning: could not save seed: {s}\n", .{@errorName(err)});
    };
    try stdout.writeStreamingAll(zio(), "  seed saved to config\n\n");

    // Offer next steps
    try stdout.writeStreamingAll(zio(), "  To start the mesh:\n");
    try writeFormatted(stdout, "    meshguard up --seed {s}\n\n", .{peer_ep});

    // Check if systemd service exists and offer auto-restart (Linux only)
    if (comptime @import("builtin").target.os.tag == .linux) {
        const service_exists = blk: {
            const stat = std.Io.Dir.openFileAbsolute(zio(), "/etc/systemd/system/meshguard.service", .{}) catch break :blk false;
            stat.close(zio());
            break :blk true;
        };

        if (service_exists) {
            try stdout.writeStreamingAll(zio(), "  systemd service detected. Restart now? [Y/n] ");

            const stdin = std.Io.File.stdin();
            var input_buf: [16]u8 = undefined;
            const input_len = readSome(stdin, &input_buf) catch 0;
            const answer = std.mem.trimEnd(u8, input_buf[0..input_len], "\n\r \t");

            if (answer.len == 0 or answer[0] == 'Y' or answer[0] == 'y') {
                try stdout.writeStreamingAll(zio(), "  restarting meshguard service...\n");
                const term = spawnAndWaitChild(.{
                    .argv = &.{ "systemctl", "restart", "meshguard" },
                    .stderr = .ignore,
                    .stdout = .ignore,
                }) catch {
                    try stderr.writeStreamingAll(zio(), "  warning: failed to restart service. Run manually:\n");
                    try stderr.writeStreamingAll(zio(), "    sudo systemctl restart meshguard\n");
                    return;
                };
                if (childExitedSuccessfully(term)) {
                    try stdout.writeStreamingAll(zio(), "  ✓ meshguard service restarted\n");
                } else {
                    try stderr.writeStreamingAll(zio(), "  warning: systemctl returned non-zero. Run manually:\n");
                    try stderr.writeStreamingAll(zio(), "    sudo systemctl restart meshguard\n");
                }
            } else {
                try stdout.writeStreamingAll(zio(), "  Remember to restart the service soon (NAT mapping expires):\n");
                try stdout.writeStreamingAll(zio(), "    sudo systemctl restart meshguard\n");
            }
        }
    }
}

// ─── Signal handling ───

var g_swim_stop: ?*lib.discovery.Swim.SwimProtocol = null;

fn signalHandler(sig: posix.SIG) callconv(.c) void {
    _ = sig;
    if (g_swim_stop) |swim_ref| {
        swim_ref.stop();
    }
}

/// SIGHUP: re-read trust lists on the event loop (see TrustReload).
fn reloadSignalHandler(sig: posix.SIG) callconv(.c) void {
    _ = sig;
    if (g_swim_stop) |swim_ref| {
        swim_ref.reload_requested.store(true, .release);
    }
}

fn installSignalHandler(swim_ref: *lib.discovery.Swim.SwimProtocol) void {
    g_swim_stop = swim_ref;

    if (comptime @import("builtin").target.os.tag == .linux or @import("builtin").target.os.tag == .macos or @import("builtin").target.os.tag == .freebsd) {
        const sa: posix.Sigaction = .{
            .handler = .{ .handler = &signalHandler },
            .mask = std.mem.zeroes(@TypeOf(@as(posix.Sigaction, undefined).mask)),
            .flags = 0,
        };
        posix.sigaction(posix.SIG.INT, &sa, null);
        posix.sigaction(posix.SIG.TERM, &sa, null);
        const reload_sa: posix.Sigaction = .{
            .handler = .{ .handler = &reloadSignalHandler },
            .mask = std.mem.zeroes(@TypeOf(@as(posix.Sigaction, undefined).mask)),
            .flags = 0,
        };
        posix.sigaction(posix.SIG.HUP, &reload_sa, null);
    } else if (comptime @import("builtin").target.os.tag == .windows) {
        // SetConsoleCtrlHandler for Ctrl+C / console close
        const k32 = struct {
            extern "kernel32" fn SetConsoleCtrlHandler(
                handler: ?*const fn (u32) callconv(.winapi) std.os.windows.BOOL,
                add: std.os.windows.BOOL,
            ) callconv(.winapi) std.os.windows.BOOL;
        };
        _ = k32.SetConsoleCtrlHandler(&windowsCtrlHandler, @fromBackingInt(@intCast(1)));
    }
}

fn windowsCtrlHandler(ctrl_type: u32) callconv(.winapi) std.os.windows.BOOL {
    // CTRL_C_EVENT = 0, CTRL_CLOSE_EVENT = 2
    if (ctrl_type == 0 or ctrl_type == 2) {
        if (g_swim_stop) |swim| swim.stop();
        return @fromBackingInt(@intCast(1)); // Handled
    }
    return @fromBackingInt(@intCast(0)); // Not handled
}

const WgHandlerCtx = struct {
    stdout: std.Io.File,
    membership: *lib.discovery.Membership.MembershipTable,
    wg_device: ?*lib.wireguard.Device.WgDevice = null,
    socket: ?*lib.net.Udp.UdpSocket = null,
    use_kernel: bool = true,
    control_socket: ?*lib.services.Control.ControlSocket = null,
    our_wg_private: [32]u8 = @as([32]u8, @splat(0)),
};

/// S2: report whether we hold a live userspace WG tunnel to `wg_pubkey`. Kernel WG
/// tracks its own sessions, so this returns false there (liveness unknown) and the
/// incarnation restart path proceeds as before.
fn wgHasActiveTunnel(ctx: *anyopaque, wg_pubkey: [32]u8) bool {
    const handler: *WgHandlerCtx = @ptrCast(@alignCast(ctx));
    const dev = handler.wg_device orelse return false;
    return dev.hasActiveTunnel(wg_pubkey);
}

/// S2 heal: re-initiate a WG handshake to a peer whose restart we detected while
/// still holding a (stale) live session — only when WE are the deterministic
/// tie-break initiator (mirrors wgOnPeerJoin), so we never race the peer into a
/// simultaneous initiation. A handshake refresh, not a teardown; the device applies
/// its own 5s rate limit. No-op in kernel/gossip-only mode.
fn wgReinitiate(ctx: *anyopaque, peer: *const lib.discovery.Membership.Peer) void {
    const handler: *WgHandlerCtx = @ptrCast(@alignCast(ctx));
    const dev = handler.wg_device orelse return;
    const wg_key = peer.wg_pubkey orelse return;
    if (std.mem.order(u8, &dev.static_public, &wg_key) != .lt) return; // only the initiator
    const Endpoint = @import("protocol/messages.zig").Endpoint;
    const ep: Endpoint = if (peer.gossip_endpoint) |e| e else if (peer.public_endpoint) |pe| pe else return;
    if (dev.reinitiate(wg_key)) |init_msg| {
        if (handler.socket) |sock| {
            _ = sock.sendToEndpoint(std.mem.asBytes(&init_msg), ep) catch 0;
        }
    } else |_| {} // peer not registered / rate-limited
}

fn wgOnPeerJoin(ctx: *anyopaque, peer: *const lib.discovery.Membership.Peer) void {
    const handler: *WgHandlerCtx = @ptrCast(@alignCast(ctx));
    const Endpoint = @import("protocol/messages.zig").Endpoint;

    if (peer.wg_pubkey) |wg_key| {
        var ip_buf: [15]u8 = undefined;
        const ip_str = lib.wireguard.Ip.formatIp(peer.mesh_ip, &ip_buf);

        if (handler.use_kernel) {
            // Kernel mode: configure via netlink
            const endpoint_addr: ?[4]u8 = if (peer.nat_type == .public) blk: {
                break :blk if (peer.gossip_endpoint) |ep|
                    ep.addr
                else if (peer.public_endpoint) |pub_ep|
                    pub_ep.addr
                else
                    null;
            } else null;

            if (comptime @import("builtin").target.os.tag == .linux) {
                const peer_ip6 = if (std.mem.allEqual(u8, &peer.mesh_ip6, 0))
                    lib.wireguard.Ip.deriveIpv6FromPubkeyBytes(peer.pubkey)
                else
                    peer.mesh_ip6;
                lib.wireguard.Config.addPeer(lib.wireguard.Config.DEFAULT_IFNAME, .{
                    .public_key = wg_key,
                    .endpoint_addr = endpoint_addr,
                    .endpoint_port = if (endpoint_addr != null) peer.wg_port else 0,
                    .allowed_ips = &.{
                        lib.wireguard.Netlink.AllowedIp.ipv4(peer.mesh_ip, 32),
                        lib.wireguard.Netlink.AllowedIp.ipv6(peer_ip6, 128),
                    },
                    .persistent_keepalive = 25,
                }) catch {
                    writeFormatted(handler.stdout, "  warning: failed to add WG peer {s}\n", .{ip_str}) catch {};
                    return;
                };
            }
        } else if (handler.wg_device) |dev| {
            // Already-established tunnel: this call is a periodic handshake
            // retransmit for a peer that is already up — leave it untouched (do
            // not re-add or rekey). Fresh joins and post-restart rejoins tear the
            // peer down first (onPeerDead), so they are never established here.
            if (dev.hasActiveTunnel(wg_key)) return;
            // Userspace mode: register peer in WgDevice
            const peer_endpoint: ?Endpoint = if (peer.gossip_endpoint) |ep| ep else if (peer.public_endpoint) |pub_ep| pub_ep else null;

            const slot = dev.addPeerWithEndpoint(peer.pubkey, wg_key, peer_endpoint orelse Endpoint.initV4(.{ 0, 0, 0, 0 }, 0), peer.mesh_ip, peer.mesh_ip6) catch {
                writeFormatted(handler.stdout, "  warning: failed to add userspace WG peer {s}\n", .{ip_str}) catch {};
                return;
            };
            dev.setPeerOrgPubkey(wg_key, peer.org_pubkey);

            // Only one side should initiate. The userspace device keeps a
            // single handshake state per peer, so simultaneous initiation
            // races both peers into responder state and transport never comes
            // up. Use a deterministic public-key tie-breaker so exactly one
            // side starts the handshake.
            const should_initiate = std.mem.order(u8, &dev.static_public, &wg_key) == .lt;

            // Initiate handshake if we have an endpoint and won the tie-break.
            if (peer_endpoint) |ep| {
                if (should_initiate) {
                    if (dev.initiateHandshake(slot)) |init_msg| {
                        // Send handshake initiation via UDP socket
                        if (handler.socket) |sock| {
                            const msg_bytes = std.mem.asBytes(&init_msg);
                            _ = sock.sendToEndpoint(msg_bytes, ep) catch 0;
                        }
                        writeFormatted(handler.stdout, "  peer joined (userspace): {s} [handshake sent]\n", .{ip_str}) catch {};
                    } else |_| {
                        writeFormatted(handler.stdout, "  peer joined (userspace): {s} [handshake pending]\n", .{ip_str}) catch {};
                    }
                } else {
                    writeFormatted(handler.stdout, "  peer joined (userspace): {s} [awaiting peer handshake]\n", .{ip_str}) catch {};
                }
            } else {
                writeFormatted(handler.stdout, "  peer joined (userspace): {s} [awaiting endpoint]\n", .{ip_str}) catch {};
            }
            return;
        }

        writeFormatted(handler.stdout, "  peer joined: {s}\n", .{ip_str}) catch {};
    }
}

fn wgOnPeerDead(ctx: *anyopaque, pubkey: [32]u8) void {
    const handler: *WgHandlerCtx = @ptrCast(@alignCast(ctx));

    if (handler.use_kernel) {
        if (handler.membership.peers.get(pubkey)) |peer| {
            if (peer.wg_pubkey) |wg_key| {
                if (comptime @import("builtin").target.os.tag == .linux) {
                    lib.wireguard.Config.removePeer(lib.wireguard.Config.DEFAULT_IFNAME, wg_key) catch {};
                }
            }
        }
    } else if (handler.wg_device) |dev| {
        // Userspace mode: remove from WgDevice
        if (handler.membership.peers.get(pubkey)) |peer| {
            if (peer.wg_pubkey) |wg_key| {
                dev.removePeer(wg_key);
            }
        }
    }
    writeFormatted(handler.stdout, "  peer removed\n", .{}) catch {};
}

fn wgOnPeerPunched(ctx: *anyopaque, peer: *const lib.discovery.Membership.Peer, endpoint: @import("protocol/messages.zig").Endpoint) void {
    const handler: *WgHandlerCtx = @ptrCast(@alignCast(ctx));

    if (peer.wg_pubkey) |wg_key| {
        var ip_buf: [15]u8 = undefined;
        const ip_str = lib.wireguard.Ip.formatIp(peer.mesh_ip, &ip_buf);

        if (handler.use_kernel) {
            if (comptime @import("builtin").target.os.tag == .linux) {
                const peer_ip6 = if (std.mem.allEqual(u8, &peer.mesh_ip6, 0))
                    lib.wireguard.Ip.deriveIpv6FromPubkeyBytes(peer.pubkey)
                else
                    peer.mesh_ip6;
                lib.wireguard.Config.addPeer(lib.wireguard.Config.DEFAULT_IFNAME, .{
                    .public_key = wg_key,
                    .endpoint_addr = endpoint.addr,
                    .endpoint_port = peer.wg_port,
                    .allowed_ips = &.{
                        lib.wireguard.Netlink.AllowedIp.ipv4(peer.mesh_ip, 32),
                        lib.wireguard.Netlink.AllowedIp.ipv6(peer_ip6, 128),
                    },
                    .persistent_keepalive = 25,
                }) catch {
                    writeFormatted(handler.stdout, "  warning: failed to update WG peer after punch\n", .{}) catch {};
                    return;
                };
            }
        } else if (handler.wg_device) |dev| {
            // Userspace mode: a punch result comes from an unauthenticated probe, so
            // it is only a hint about where the peer may be reachable. Never move the
            // peer's endpoint on it (anyone able to forge a holepunch request could
            // redirect our traffic). When we are the designated initiator, send a
            // handshake there instead; the endpoint is rebound only once the response
            // authenticates (handleResponseFromEndpoint).
            if (std.mem.order(u8, &dev.static_public, &wg_key) == .lt) {
                if (dev.reinitiate(wg_key)) |init_msg| {
                    if (handler.socket) |sock| {
                        _ = sock.sendToEndpoint(std.mem.asBytes(&init_msg), endpoint) catch 0;
                    }
                } else |_| {}
            }
        }

        writeFormatted(handler.stdout, "  peer punched: {s} (direct path probed; awaiting authenticated handshake)\n", .{ip_str}) catch {};
    }
}

// Replay ring for authenticated application frames, keyed by (sender, nonce) so
// one busy sender cannot flush another sender's nonces. A relay or on-path party
// can still replay a frame older than the ring; applications that need stronger
// guarantees carry their own sequence numbers.
const AppNonceKey = [32 + 12]u8;
var recent_app_nonces: [1024]AppNonceKey = undefined;
var recent_app_nonces_head: usize = 0;
var recent_app_nonces_count: usize = 0;
var recent_app_nonces_lock: std.Io.Mutex = .init;

fn isDuplicateAppNonce(sender: [32]u8, nonce: [12]u8) bool {
    var key: AppNonceKey = undefined;
    @memcpy(key[0..32], &sender);
    @memcpy(key[32..], &nonce);

    recent_app_nonces_lock.lockUncancelable(zio());
    defer recent_app_nonces_lock.unlock(zio());

    var i: usize = 0;
    while (i < recent_app_nonces_count) : (i += 1) {
        if (std.mem.eql(u8, &recent_app_nonces[i], &key)) {
            return true;
        }
    }

    recent_app_nonces[recent_app_nonces_head] = key;
    recent_app_nonces_head = (recent_app_nonces_head + 1) % recent_app_nonces.len;
    if (recent_app_nonces_count < recent_app_nonces.len) {
        recent_app_nonces_count += 1;
    }
    return false;
}

fn wgOnAppMessage(ctx: *anyopaque, data: []const u8) void {
    const handler: *WgHandlerCtx = @ptrCast(@alignCast(ctx));
    const control = handler.control_socket orelse return;

    // Minimum 0x50 packet: 1 + 32 + 32 + 12 + 16 = 93 bytes
    if (data.len < 93 or data[0] != 0x50) return;

    // Wire format: [0x50] [32B dest] [32B sender] [12B nonce] [N ciphertext] [16B tag]
    const sender_pubkey = data[33..65];
    const nonce: [12]u8 = data[65..77].*;
    const payload_len = data.len - 77 - 16;
    if (payload_len > 1024) return;

    var peer_key: [32]u8 = undefined;
    @memcpy(&peer_key, sender_pubkey);
    const peer = handler.membership.peers.get(peer_key) orelse return;
    const peer_wg_pubkey = peer.wg_pubkey orelse return;
    // SECURITY: a WireGuard key learned from third-party gossip authenticates
    // nobody unless it is the identity's own derived key. Otherwise wait for the
    // peer's signed binding or certificate before accepting frames in its name.
    if (peer.wg_key_source == .gossip and !lib.identity.Binding.isDerived(peer_key, peer_wg_pubkey)) return;
    var plaintext: [1024]u8 = undefined;
    _ = AppPacket.open(control.our_pubkey, handler.our_wg_private, peer_wg_pubkey, data, &plaintext) catch return;

    // Replay state is updated only after authentication, so forged packets cannot
    // evict real nonces. Transfer frames are idempotent and carry their own replay
    // rules; keeping them out of this small ring stops bulk traffic from flushing
    // the nonces that protect application messages.
    const plaintext_slice = plaintext[0..payload_len];
    if (!lib.protocol.Transfer.looksLikeTransferFrame(plaintext_slice) and isDuplicateAppNonce(peer_key, nonce)) return;
    _ = control.pushMessage(peer_key, plaintext_slice);
}

fn sendControlDatagram(ctx: *anyopaque, data: []const u8, ep: lib.protocol.Messages.Endpoint) bool {
    const swim_ptr: *lib.discovery.Swim.SwimProtocol = @ptrCast(@alignCast(ctx));
    _ = swim_ptr.socket.sendToEndpoint(data, ep) catch return false;
    return true;
}

fn tickControlSwim(ctx: *anyopaque) void {
    const swim_ptr: *lib.discovery.Swim.SwimProtocol = @ptrCast(@alignCast(ctx));
    swim_ptr.tick() catch {};
}

/// Maximum data-plane worker threads (TUN readers + encrypt workers combined).
const MAX_WORKERS: usize = 8;
const MAX_RX_WORKERS: usize = 8; // Parallel UDP RX + decrypt workers
const MAX_ENCRYPT_WORKERS: usize = 16;

/// Max packets in an idle partial TUN batch eligible for inline TX encryption
/// directly on the TUN reader thread (W4-DP2 low-PPS ping latency recovery).
/// Avoids waking a sleeping crypto worker thread over a futex for 1–2 interactive
/// packets when `peer.tx_ring` is empty and uncontended, while bulk bursts still
/// dispatch straight to parallel crypto workers.
const INLINE_TX_MAX_PACKETS: u16 = 2;

/// Resolve the number of Linux userspace parallel TX encrypt workers (W4-DP2).
/// - Explicit `--encrypt-workers <n>` is honored verbatim (clamped to MAX_ENCRYPT_WORKERS;
///   explicit `0` selects legacy serial mode).
/// - When omitted (`null`), multi-core hosts auto-select `min(4, max(2, cpu_count / 2))`
///   and single-core hosts stay in serial mode (`0`) to avoid extra threads/pool overhead.
fn resolveEncryptWorkers(explicit: ?usize, cpu_count: usize) usize {
    if (explicit) |n| return @min(n, MAX_ENCRYPT_WORKERS);
    if (cpu_count <= 1) return 0;
    return @min(@as(usize, 4), @max(@as(usize, 2), cpu_count / 2));
}

/// Send one encrypted UDP datagram non-blockingly on `udp_fd` (Linux inline fast path).
inline fn sendDirectUdpDatagram(
    udp_fd: posix.fd_t,
    data: []const u8,
    dest_addr: [4]u8,
    dest_port: u16,
) void {
    var addr = posix.sockaddr.in{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, dest_port),
        .addr = @bitCast(dest_addr),
        .zero = @splat(0),
    };
    _ = linux.sendto(
        udp_fd,
        data.ptr,
        data.len,
        linux.MSG.DONTWAIT,
        @ptrCast(&addr),
        @sizeOf(posix.sockaddr.in),
    );
}

// ── Zero-copy parallel encryption pipeline ──────────────────────────────

/// Stage 1: TUN reader pipeline — reads from TUN, builds PacketBatches per-peer,
/// assigns nonces in bulk, pushes batch indices to CryptoQueue + PeerTxRing.
/// For tiny idle partial batches (<= INLINE_TX_MAX_PACKETS) with an empty,
/// uncontended PeerTxRing, encrypts & sends inline to eliminate futex wakeup latency.
fn tunReaderPipeline(
    running: *const std.atomic.Value(bool),
    wg_dev: *lib.wireguard.Device.WgDevice,
    tun_fd: posix.fd_t,
    udp_fd: posix.fd_t,
    vnet_hdr: bool,
    pool: *lib.net.Pipeline.DataPlanePool,
    crypto_q: *lib.net.Pipeline.CryptoQueue,
) void {
    const Offload = lib.net.Offload;
    const Pipeline = lib.net.Pipeline;
    const MAX_PEERS = lib.wireguard.Device.MAX_PEERS;

    var tun_buf: [Offload.VNET_HDR_LEN + 65535]u8 align(@alignOf(Offload.VirtioNetHdr)) = undefined;
    // Per-peer batch building: thread-local staging
    var local_batches: [MAX_PEERS]?u16 = @splat(null);

    // Thread-local buffer cache to avoid per-packet mutex contention
    const BUF_CACHE_SIZE: usize = 128;
    var buf_cache: [BUF_CACHE_SIZE]u16 = undefined;
    var buf_cache_count: usize = 0;

    while (running.load(.acquire)) {
        var fds = [_]posix.pollfd{
            .{ .fd = tun_fd, .events = posix.POLL.IN, .revents = 0 },
        };
        _ = posix.poll(&fds, 50) catch continue;

        if (fds[0].revents & posix.POLL.IN == 0) continue;

        // Track which peers have partial batches to flush
        var touched_peers: [MAX_PEERS]bool = @splat(false);

        // Drain available packets
        while (true) {
            const n = posix.read(tun_fd, &tun_buf) catch break;
            if (n == 0) break;

            if (vnet_hdr) {
                if (n <= Offload.VNET_HDR_LEN) continue;
                const vhdr: *const Offload.VirtioNetHdr = @ptrCast(@alignCast(&tun_buf));
                const ip_data = tun_buf[Offload.VNET_HDR_LEN..n];

                if (vhdr.gso_type != Offload.GSO_NONE) {
                    // ── ZERO-COPY GSO path ──
                    // Split directly into pool buffers, eliminating the seg_bufs intermediate copy.
                    // All segments share the same dst IP → one locked peer lookup for entire GSO batch (IPv4 + IPv6).
                    const route = lookupPeerRouteLocked(wg_dev, ip_data) orelse continue;
                    const peer_slot = route.slot;

                    // Ensure we have enough buffers in local cache (up to 64 segments)
                    const max_segs: usize = 64;
                    while (buf_cache_count < max_segs) {
                        const remaining = buf_cache[buf_cache_count..];
                        const filled = pool.allocBufferBatch(remaining);
                        if (filled == 0) break;
                        buf_cache_count += filled;
                    }
                    if (buf_cache_count == 0) continue;

                    const avail = @min(buf_cache_count, max_segs);

                    // Build output slices pointing directly into pool buffer data areas
                    var pool_slices: [64][]u8 = undefined;
                    var pool_indices: [64]u16 = undefined;
                    for (0..avail) |i| {
                        const idx = buf_cache[buf_cache_count - 1 - i];
                        pool_indices[i] = idx;
                        pool_slices[i] = pool.buffers[idx].data[Pipeline.WG_HEADER_LEN..];
                    }

                    var seg_sizes: [64]usize = undefined;
                    const seg_count = Offload.gsoSplit(
                        vhdr.*,
                        ip_data,
                        pool_slices[0..avail],
                        &seg_sizes,
                        avail,
                    );

                    if (seg_count == 0) continue;
                    // Consume the used buffers from cache
                    buf_cache_count -= seg_count;

                    // Allocate or reuse batch for this peer
                    if (local_batches[peer_slot] == null) {
                        local_batches[peer_slot] = pool.allocBatch() orelse {
                            pool.freeBuffers(pool_indices[0..seg_count]);
                            continue;
                        };
                    }
                    touched_peers[peer_slot] = true;

                    // Stage all segments into the batch (no memcpy — data already in pool buffers)
                    for (0..seg_count) |s| {
                        const buf_idx = pool_indices[s];
                        var pkt = &pool.buffers[buf_idx];
                        pkt.len = @intCast(seg_sizes[s]);
                        pkt.endpoint_addr = route.endpoint_addr;
                        pkt.endpoint_port = route.endpoint_port;

                        const batch_idx = local_batches[peer_slot] orelse {
                            // Batch pool exhausted: drop the remaining segments rather
                            // than dereferencing null (undefined behaviour in ReleaseFast).
                            pool.freeBuffers(pool_indices[s..seg_count]);
                            break;
                        };
                        var batch = &pool.batches[batch_idx];
                        batch.buf_indices[batch.count] = buf_idx;
                        batch.lengths[batch.count] = @intCast(seg_sizes[s]);
                        batch.count += 1;

                        if (batch.count >= Pipeline.BATCH_SIZE) {
                            dispatchBatch(wg_dev, pool, crypto_q, udp_fd, @intCast(peer_slot), batch_idx, false);
                            local_batches[peer_slot] = pool.allocBatch();
                        }
                    }
                } else {
                    if (ip_data.len < 20) continue;
                    const mutable_data = tun_buf[Offload.VNET_HDR_LEN..n];
                    Offload.completeChecksum(vhdr.*, mutable_data);
                    stageSegment(wg_dev, pool, crypto_q, udp_fd, mutable_data, &local_batches, &touched_peers, &buf_cache, &buf_cache_count);
                }
            } else {
                if (n < 20) continue;
                stageSegment(wg_dev, pool, crypto_q, udp_fd, tun_buf[0..n], &local_batches, &touched_peers, &buf_cache, &buf_cache_count);
            }
        }

        // Flush partial batches for all touched peers (bound latency; allow inline TX for 1–2 pkt interactive bursts)
        for (0..MAX_PEERS) |slot| {
            if (touched_peers[slot]) {
                if (local_batches[slot]) |batch_idx| {
                    dispatchBatch(wg_dev, pool, crypto_q, udp_fd, @intCast(slot), batch_idx, true);
                    local_batches[slot] = null;
                }
            }
        }
    }
}

/// io_uring-based TUN reader pipeline.
/// Replaces poll()+read() with pre-submitted io_uring read SQEs (32 in-flight).
/// All packet processing (GSO split, peer lookup, batch staging) is identical
/// to tunReaderPipeline.
fn tunReaderIoUring(
    running: *const std.atomic.Value(bool),
    wg_dev: *lib.wireguard.Device.WgDevice,
    tun_fd: posix.fd_t,
    udp_fd: posix.fd_t,
    vnet_hdr: bool,
    pool: *lib.net.Pipeline.DataPlanePool,
    crypto_q: *lib.net.Pipeline.CryptoQueue,
) void {
    const Offload = lib.net.Offload;
    const Pipeline = lib.net.Pipeline;
    const MAX_PEERS = lib.wireguard.Device.MAX_PEERS;
    const IoUringReader = lib.net.IoUring.TunRingReader;

    // Initialize io_uring reader — if this fails, fall back to poll+read
    var reader = IoUringReader.init(tun_fd) catch {
        // Fallback to legacy poll+read path
        tunReaderPipeline(running, wg_dev, tun_fd, udp_fd, vnet_hdr, pool, crypto_q);
        return;
    };
    defer reader.deinit();

    // Per-peer batch building: thread-local staging
    var local_batches: [MAX_PEERS]?u16 = @splat(null);

    // Thread-local buffer cache to avoid per-packet mutex contention
    const BUF_CACHE_SIZE: usize = 128;
    var buf_cache: [BUF_CACHE_SIZE]u16 = undefined;
    var buf_cache_count: usize = 0;

    // CQE batch buffer
    var cqes: [IoUringReader.RING_DEPTH]std.os.linux.io_uring_cqe = undefined;

    while (running.load(.acquire)) {
        // Wait for at least 1 completed read
        const n_cqes = reader.waitCompletions(&cqes, 1) catch continue;
        if (n_cqes == 0) continue;

        // Track which peers have partial batches to flush
        var touched_peers: [MAX_PEERS]bool = @splat(false);

        // Process each completed read
        for (cqes[0..n_cqes]) |cqe| {
            const slot: u32 = @intCast(cqe.user_data);

            // Get the read data from this CQE
            const data = reader.getReadData(cqe) orelse {
                // Error or zero-length read — resubmit and continue
                reader.resubmit(slot, tun_fd) catch {};
                continue;
            };

            const n = data.len;

            if (vnet_hdr) {
                if (n <= Offload.VNET_HDR_LEN) {
                    reader.resubmit(slot, tun_fd) catch {};
                    continue;
                }
                const vhdr: *const Offload.VirtioNetHdr = @ptrCast(@alignCast(data.ptr));
                const ip_data = data[Offload.VNET_HDR_LEN..];

                if (vhdr.gso_type != Offload.GSO_NONE) {
                    // ── ZERO-COPY GSO path (identical to tunReaderPipeline, IPv4 + IPv6) ──
                    const route = lookupPeerRouteLocked(wg_dev, ip_data) orelse {
                        reader.resubmit(slot, tun_fd) catch {};
                        continue;
                    };
                    const peer_slot = route.slot;

                    const max_segs: usize = 64;
                    while (buf_cache_count < max_segs) {
                        const remaining = buf_cache[buf_cache_count..];
                        const filled = pool.allocBufferBatch(remaining);
                        if (filled == 0) break;
                        buf_cache_count += filled;
                    }
                    if (buf_cache_count == 0) {
                        reader.resubmit(slot, tun_fd) catch {};
                        continue;
                    }

                    const avail = @min(buf_cache_count, max_segs);
                    var pool_slices: [64][]u8 = undefined;
                    var pool_indices: [64]u16 = undefined;
                    for (0..avail) |i| {
                        const idx = buf_cache[buf_cache_count - 1 - i];
                        pool_indices[i] = idx;
                        pool_slices[i] = pool.buffers[idx].data[Pipeline.WG_HEADER_LEN..];
                    }

                    var seg_sizes: [64]usize = undefined;
                    const seg_count = Offload.gsoSplit(
                        vhdr.*,
                        ip_data,
                        pool_slices[0..avail],
                        &seg_sizes,
                        avail,
                    );

                    if (seg_count == 0) {
                        reader.resubmit(slot, tun_fd) catch {};
                        continue;
                    }
                    buf_cache_count -= seg_count;

                    if (local_batches[peer_slot] == null) {
                        local_batches[peer_slot] = pool.allocBatch() orelse {
                            pool.freeBuffers(pool_indices[0..seg_count]);
                            reader.resubmit(slot, tun_fd) catch {};
                            continue;
                        };
                    }
                    touched_peers[peer_slot] = true;

                    for (0..seg_count) |s| {
                        const buf_idx = pool_indices[s];
                        var pkt = &pool.buffers[buf_idx];
                        pkt.len = @intCast(seg_sizes[s]);
                        pkt.endpoint_addr = route.endpoint_addr;
                        pkt.endpoint_port = route.endpoint_port;

                        const batch_idx = local_batches[peer_slot] orelse {
                            // Batch pool exhausted: drop the remaining segments rather
                            // than dereferencing null (undefined behaviour in ReleaseFast).
                            pool.freeBuffers(pool_indices[s..seg_count]);
                            break;
                        };
                        var batch = &pool.batches[batch_idx];
                        batch.buf_indices[batch.count] = buf_idx;
                        batch.lengths[batch.count] = @intCast(seg_sizes[s]);
                        batch.count += 1;

                        if (batch.count >= Pipeline.BATCH_SIZE) {
                            dispatchBatch(wg_dev, pool, crypto_q, udp_fd, @intCast(peer_slot), batch_idx, false);
                            local_batches[peer_slot] = pool.allocBatch();
                        }
                    }
                } else {
                    if (ip_data.len < 20) {
                        reader.resubmit(slot, tun_fd) catch {};
                        continue;
                    }
                    // Need mutable slice for checksum — copy into a temp buffer
                    // because io_uring slot buffer may be const
                    var mutable_buf: [65535]u8 = undefined;
                    const pkt_len = ip_data.len;
                    @memcpy(mutable_buf[0..pkt_len], ip_data);
                    Offload.completeChecksum(vhdr.*, mutable_buf[0..pkt_len]);
                    stageSegment(wg_dev, pool, crypto_q, udp_fd, mutable_buf[0..pkt_len], &local_batches, &touched_peers, &buf_cache, &buf_cache_count);
                }
            } else {
                if (n < 20) {
                    reader.resubmit(slot, tun_fd) catch {};
                    continue;
                }
                stageSegment(wg_dev, pool, crypto_q, udp_fd, data[0..n], &local_batches, &touched_peers, &buf_cache, &buf_cache_count);
            }

            // Resubmit read SQE for this slot
            reader.resubmit(slot, tun_fd) catch {};
        }

        // Flush partial batches for all touched peers
        for (0..MAX_PEERS) |slot_idx| {
            if (touched_peers[slot_idx]) {
                if (local_batches[slot_idx]) |batch_idx| {
                    dispatchBatch(wg_dev, pool, crypto_q, udp_fd, @intCast(slot_idx), batch_idx, true);
                    local_batches[slot_idx] = null;
                }
            }
        }
    }
}

/// Route an outbound IPv4 or IPv6 packet to its destination WgDevice peer slot.
/// Caller MUST hold `wg_dev.lock` (shared or exclusive).
fn lookupPeerSlotByIpLocked(wg_dev: *const lib.wireguard.Device.WgDevice, ip_pkt: []const u8) ?usize {
    return wg_dev.lookupByIpPacketLocked(ip_pkt);
}

/// Snapshot of a peer's routing slot and IPv4 underlay endpoint taken under shared wg_dev.lock.
const PeerRoute = struct {
    slot: usize,
    endpoint_addr: [4]u8,
    endpoint_port: u16,
};

/// Thread-safe peer lookup + endpoint snapshot for the TX pipeline (IPv4 + IPv6).
fn lookupPeerRouteLocked(wg_dev: *lib.wireguard.Device.WgDevice, ip_pkt: []const u8) ?PeerRoute {
    const route = wg_dev.lookupRouteForPacket(ip_pkt) orelse return null;
    if (route.endpoint_port == 0 or std.mem.allEqual(u8, &route.endpoint_addr, 0)) return null;
    return .{
        .slot = route.slot,
        .endpoint_addr = route.endpoint_addr,
        .endpoint_port = route.endpoint_port,
    };
}

/// Stage a single IP segment into the per-peer batch.
fn stageSegment(
    wg_dev: *lib.wireguard.Device.WgDevice,
    pool: *lib.net.Pipeline.DataPlanePool,
    crypto_q: *lib.net.Pipeline.CryptoQueue,
    udp_fd: posix.fd_t,
    ip_packet: []const u8,
    local_batches: *[lib.wireguard.Device.MAX_PEERS]?u16,
    touched_peers: *[lib.wireguard.Device.MAX_PEERS]bool,
    buf_cache: *[128]u16,
    buf_cache_count: *usize,
) void {
    const Pipeline = lib.net.Pipeline;
    if (ip_packet.len < 20 or ip_packet.len > 1500) return;

    const route = lookupPeerRouteLocked(wg_dev, ip_packet) orelse return;
    const peer_slot = route.slot;

    // Allocate or reuse batch for this peer
    if (local_batches[peer_slot] == null) {
        local_batches[peer_slot] = pool.allocBatch() orelse return; // drop if OOM
    }

    const batch_idx = local_batches[peer_slot].?;
    var batch = &pool.batches[batch_idx];

    // Thread-local buffer cache: refill in bulk when empty
    if (buf_cache_count.* == 0) {
        buf_cache_count.* = pool.allocBufferBatch(buf_cache);
        if (buf_cache_count.* == 0) return; // pool exhausted, drop
    }

    // Pop from local cache (zero contention)
    buf_cache_count.* -= 1;
    const buf_idx = buf_cache[buf_cache_count.*];
    var pkt = &pool.buffers[buf_idx];

    // ZERO-COPY: write IP payload at offset 16, leaving room for WG transport header
    @memcpy(pkt.data[Pipeline.WG_HEADER_LEN..][0..ip_packet.len], ip_packet);
    pkt.len = @intCast(ip_packet.len);
    pkt.endpoint_addr = route.endpoint_addr;
    pkt.endpoint_port = route.endpoint_port;

    // Add to batch
    batch.buf_indices[batch.count] = buf_idx;
    batch.lengths[batch.count] = @intCast(ip_packet.len);
    batch.count += 1;
    touched_peers[peer_slot] = true;

    // If batch is full, dispatch immediately
    if (batch.count >= Pipeline.BATCH_SIZE) {
        dispatchBatch(wg_dev, pool, crypto_q, udp_fd, @intCast(peer_slot), batch_idx, false);
        local_batches[peer_slot] = null;
    }
}

/// Drain Ready batches from `peer.tx_ring` while closing the post-unlock
/// missed-flush race (if another worker marked the head batch Ready right
/// before we released `send_lock`, re-acquire once and flush it).
/// Never reads non-atomic `PeerTxRing.ring[]` or `.monotonic` `isEmpty()`
/// outside `send_lock`: `blocked_head` is captured while holding `send_lock`
/// and post-unlock re-checks only inspect atomic `.state` / `head` / `tail`.
fn drainPeerTxRingOpportunistic(
    peer: *lib.wireguard.Device.WgPeer,
    pool: *lib.net.Pipeline.DataPlanePool,
    udp_fd: posix.fd_t,
) void {
    const Pipeline = lib.net.Pipeline;
    while (peer.tx_ring.send_lock.tryLock()) {
        const blocked_head = flushPeerTxRing(peer, pool, udp_fd);
        peer.tx_ring.send_lock.unlock(zio());
        if (blocked_head) |head_idx| {
            if (pool.batches[head_idx].state.load(.acquire) != @backingInt(Pipeline.BatchState.Ready)) break;
        } else {
            if (peer.tx_ring.head.load(.acquire) == peer.tx_ring.tail.load(.acquire)) break;
        }
    }
}

/// Dispatch a complete batch: assign nonces, push to CryptoQueue + PeerTxRing.
/// When `allow_inline` is true and the batch is tiny (<= INLINE_TX_MAX_PACKETS)
/// on an idle, empty `peer.tx_ring`, encrypts & sends directly on the calling
/// thread while holding `send_lock` (preserving strict nonce order on the wire
/// while avoiding a cross-core futex wake to a sleeping crypto worker).
fn dispatchBatch(
    wg_dev: *lib.wireguard.Device.WgDevice,
    pool: *lib.net.Pipeline.DataPlanePool,
    crypto_q: *lib.net.Pipeline.CryptoQueue,
    udp_fd: posix.fd_t,
    peer_slot: u16,
    batch_idx: u16,
    allow_inline: bool,
) void {
    const Pipeline = lib.net.Pipeline;
    var batch = &pool.batches[batch_idx];
    // SECURITY (H6): shared lock excludes removePeer from zeroing this tunnel
    // mid-use. Outermost on the data path (taken before tx_ring.push_lock).
    wg_dev.lock.lockSharedUncancelable(zio());
    defer wg_dev.lock.unlockShared(zio());
    var peer = &(wg_dev.peers[peer_slot] orelse {
        pool.freeBuffers(batch.buf_indices[0..batch.count]);
        pool.freeBatch(batch_idx);
        return;
    });
    batch.peer_slot = peer_slot;

    const tun = &(peer.active_tunnel orelse {
        // No active tunnel — bulk-return resources
        pool.freeBuffers(batch.buf_indices[0..batch.count]);
        pool.freeBatch(batch_idx);
        return;
    });

    // 1. Lock per-peer push_lock briefly for bounded ring check + nonce assignment
    peer.tx_ring.push_lock.lockUncancelable(zio());

    // Low-PPS inline fast path (W4-DP2): holding push_lock + send_lock on an
    // empty ring proves zero earlier batches are in flight. We reserve nonces
    // first, release push_lock immediately so parallel readers stay unblocked,
    // encrypt + send directly under send_lock (preventing any newer batch from
    // overtaking us), and flush any batch that became Ready meanwhile.
    if (allow_inline and batch.count > 0 and batch.count <= INLINE_TX_MAX_PACKETS) {
        if (peer.tx_ring.send_lock.tryLock()) {
            if (peer.tx_ring.isEmpty()) {
                const start_nonce = tun.send_counter.reserve(batch.count);
                peer.tx_ring.push_lock.unlock(zio());

                const now_ns = nowAwakeNs();
                for (0..batch.count) |i| {
                    var pkt = &pool.buffers[batch.buf_indices[i]];
                    if (tun.encryptPreassignedWithTime(&pkt.data, batch.lengths[i], start_nonce + i, now_ns)) |enc_len| {
                        sendDirectUdpDatagram(udp_fd, pkt.data[0..enc_len], peer.endpoint_addr, peer.endpoint_port);
                    }
                }
                pool.freeBuffers(batch.buf_indices[0..batch.count]);
                pool.freeBatch(batch_idx);

                const blocked_head: ?u16 = if (!peer.tx_ring.isEmpty()) flushPeerTxRing(peer, pool, udp_fd) else null;
                peer.tx_ring.send_lock.unlock(zio());
                if (blocked_head) |head_idx| {
                    if (pool.batches[head_idx].state.load(.acquire) == @backingInt(Pipeline.BatchState.Ready)) {
                        drainPeerTxRingOpportunistic(peer, pool, udp_fd);
                    }
                } else if (peer.tx_ring.head.load(.acquire) != peer.tx_ring.tail.load(.acquire)) {
                    drainPeerTxRingOpportunistic(peer, pool, udp_fd);
                }
                return;
            }
            peer.tx_ring.send_lock.unlock(zio());
        }
    }

    // Reject before reserving nonces if the peer's TxRing is full (no overwrite/leak)
    if (peer.tx_ring.isFull()) {
        peer.tx_ring.push_lock.unlock(zio());
        pool.freeBuffers(batch.buf_indices[0..batch.count]);
        pool.freeBatch(batch_idx);
        return;
    }

    // Remember which key set these nonces belong to (see cryptoWorkerPipeline).
    batch.tunnel_generation = tun.generation;

    // Bulk nonce assignment: reserve(count) claims a contiguous block
    const start_nonce = tun.send_counter.reserve(batch.count);
    for (0..batch.count) |i| {
        batch.nonces[i] = start_nonce + i;
    }

    // Push batch index into per-peer TxRing (maintains nonce ordering)
    const pushed = peer.tx_ring.tryPush(batch_idx);
    std.debug.assert(pushed);

    peer.tx_ring.push_lock.unlock(zio());

    // 2. Mark batch as Encrypting and dispatch to crypto workers
    batch.state.store(@backingInt(Pipeline.BatchState.Encrypting), .release);
    crypto_q.push(batch_idx);
}

/// Stage 2 + Opportunistic Stage 3: Crypto worker + Tx flusher.
/// Pops batches from CryptoQueue, encrypts all packets in-place (zero-copy via pool indices),
/// marks batch Ready, then tries to acquire peer's send_lock to flush Ready batches in order.
fn cryptoWorkerPipeline(
    running: *const std.atomic.Value(bool),
    wg_dev: *lib.wireguard.Device.WgDevice,
    udp_fd: posix.fd_t,
    pool: *lib.net.Pipeline.DataPlanePool,
    crypto_q: *lib.net.Pipeline.CryptoQueue,
) void {
    const Pipeline = lib.net.Pipeline;

    while (running.load(.acquire)) {
        const batch_idx = crypto_q.pop() orelse break; // null = closed
        // SECURITY (H6): shared lock for this batch's tunnel access (encrypt +
        // opportunistic flush) so removePeer cannot zero the keys mid-encrypt.
        // Outermost lock; send_lock below is acquired via tryLock (never blocks).
        wg_dev.lock.lockSharedUncancelable(zio());
        defer wg_dev.lock.unlockShared(zio());
        var batch = &pool.batches[batch_idx];
        var peer = &(wg_dev.peers[batch.peer_slot] orelse continue);
        var tun = &(peer.active_tunnel orelse continue);

        // STAGE 2: Encrypt all packets in-place (100% cache-local, no locks, 1 clock read/batch)
        if (tun.generation == batch.tunnel_generation) {
            const batch_now_ns = nowAwakeNs();
            for (0..batch.count) |i| {
                var pkt = &pool.buffers[batch.buf_indices[i]];
                if (tun.encryptPreassignedWithTime(&pkt.data, batch.lengths[i], batch.nonces[i], batch_now_ns)) |enc_len| {
                    pkt.len = @intCast(enc_len);
                } else {
                    pkt.len = 0; // mark as failed
                }
            }
        } else {
            // SECURITY: the nonces were reserved from the tunnel that was active at
            // dispatch. A handshake has since installed new keys with a fresh counter;
            // encrypting under those keys with the old counter values would reuse
            // every one of these nonces once the new counter catches up (keystream
            // and Poly1305 key reuse). Fail the whole batch; the flusher frees it.
            for (0..batch.count) |i| pool.buffers[batch.buf_indices[i]].len = 0;
        }

        // Mark batch as Ready for sequential sending
        batch.state.store(@backingInt(Pipeline.BatchState.Ready), .release);

        // STAGE 3: Opportunistic Tx flush
        // If another crypto worker is already sending for this peer, tryLock fails
        // and we safely go back to encrypting. They will drain our Ready batch.
        drainPeerTxRingOpportunistic(peer, pool, udp_fd);
    }
}

/// Drain all Ready batches from a peer's TxRing in strict nonce order.
/// Called while holding peer.tx_ring.send_lock.
/// Returns the head batch index if draining stopped on a non-Ready batch
/// (captured while holding `send_lock` so callers can re-check its atomic
/// `.state` post-unlock without reading `ring[]` locklessly), or `null` if
/// the ring drained empty.
/// Uses zero-copy GSO (iovec into pool buffers) with flush-and-continue;
/// falls back to sendmmsg only if the kernel rejects GSO.
fn flushPeerTxRing(
    peer: *lib.wireguard.Device.WgPeer,
    pool: *lib.net.Pipeline.DataPlanePool,
    udp_fd: posix.fd_t,
) ?u16 {
    const Pipeline = lib.net.Pipeline;
    const BatchUdp = lib.net.BatchUdp;

    // Track GSO availability atomically across crypto workers (DP-4)
    const GsoState = struct {
        var available = std.atomic.Value(bool).init(true);
        var logged = std.atomic.Value(bool).init(false);

        fn isTransientErr(err_num: usize) bool {
            return err_num == @backingInt(posix.E.AGAIN) or
                err_num == @backingInt(posix.E.INTR) or
                err_num == @backingInt(posix.E.NOBUFS);
        }

        fn recordFailure(err_num: usize) void {
            if (isTransientErr(err_num)) return;
            available.store(false, .release);
            if (!logged.swap(true, .acq_rel)) {
                var err_buf: [128]u8 = undefined;
                const msg = std.fmt.bufPrint(&err_buf, "  GSO failed: errno={d}, using sendmmsg fallback\n", .{err_num}) catch "  GSO failed\n";
                writeFdNoErr(2, msg);
            }
        }
    };

    // Zero-copy GSO sender — builds iovec array pointing into pool buffers
    var gso_tx = BatchUdp.ZeroCopyGSOSender{};
    // Sendmmsg fallback — only used if GSO fails
    var mmsg_tx = BatchUdp.BatchSender{};
    var blocked_head: ?u16 = null;

    while (!peer.tx_ring.isEmpty()) {
        const head_idx = peer.tx_ring.peekHead();
        var head_batch = &pool.batches[head_idx];

        // Strict ROB: if next sequential batch isn't Ready, stop!
        if (head_batch.state.load(.acquire) != @backingInt(Pipeline.BatchState.Ready)) {
            blocked_head = head_idx;
            break;
        }

        var fallback_start: usize = 0;
        var gso_ok = GsoState.available.load(.acquire);
        if (gso_ok and head_batch.count > 1) {
            // ── Zero-copy GSO path ──
            // ZeroCopyGSOSender.append enforces Linux UDP_SEGMENT length invariants
            // (all non-final segments == segment_size, at most one trailing shorter
            // segment sealing the burst), returning false whenever we must flush.
            var chunk_start: usize = 0;
            var gso_failed = false;
            for (0..head_batch.count) |i| {
                const pkt = &pool.buffers[head_batch.buf_indices[i]];
                if (pkt.len == 0) continue;

                if (!gso_tx.append(pkt.data[0..pkt.len])) {
                    if (gso_tx.used > 0) {
                        const result = gso_tx.sendGSO(udp_fd, peer.endpoint_addr, peer.endpoint_port);
                        if (result.bytes_sent == 0 and result.err != 0) {
                            GsoState.recordFailure(result.err);
                            gso_ok = GsoState.available.load(.acquire);
                            gso_tx.reset();
                            fallback_start = chunk_start;
                            gso_failed = true;
                            break;
                        }
                        gso_tx.reset();
                    }
                    chunk_start = i;
                    if (!gso_tx.append(pkt.data[0..pkt.len])) {
                        // Single packet exceeds GSO chunk: send via sendmmsg fallback
                        fallback_start = i;
                        gso_failed = true;
                        break;
                    }
                }
            }

            // Flush remaining GSO segments for this batch
            if (!gso_failed and gso_tx.used > 0) {
                const result = gso_tx.sendGSO(udp_fd, peer.endpoint_addr, peer.endpoint_port);
                if (result.bytes_sent == 0 and result.err != 0) {
                    GsoState.recordFailure(result.err);
                    fallback_start = chunk_start;
                    gso_failed = true;
                }
                gso_tx.reset();
            }

            if (!gso_failed) {
                // GSO succeeded — free resources and advance
                pool.freeBuffers(head_batch.buf_indices[0..head_batch.count]);
                head_batch.state.store(@backingInt(Pipeline.BatchState.Empty), .release);
                pool.freeBatch(head_idx);
                peer.tx_ring.advanceHead();
                continue;
            }
            // If GSO failed mid-batch, fall through to sendmmsg ONLY for unsent segments
        }

        // ── sendmmsg fallback path ──
        for (fallback_start..head_batch.count) |i| {
            const pkt = &pool.buffers[head_batch.buf_indices[i]];
            if (pkt.len > 0) {
                mmsg_tx.queue(pkt.data[0..pkt.len], peer.endpoint_addr, peer.endpoint_port);
            }
        }

        if (mmsg_tx.count >= BatchUdp.BATCH_SIZE - Pipeline.BATCH_SIZE) {
            _ = mmsg_tx.flush(udp_fd);
        }

        pool.freeBuffers(head_batch.buf_indices[0..head_batch.count]);
        head_batch.state.store(@backingInt(Pipeline.BatchState.Empty), .release);
        pool.freeBatch(head_idx);
        peer.tx_ring.advanceHead();
    }

    // Flush any remaining queued packets
    if (mmsg_tx.count > 0) {
        _ = mmsg_tx.flush(udp_fd);
    }
    return blocked_head;
}

/// Legacy data-plane worker: reads TUN, encrypts, sends UDP (serial).
/// Used only when encrypt_workers == 0 (legacy mode).
fn dataPlaneWorker(
    running: *const std.atomic.Value(bool),
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    tun_fd: posix.fd_t,
    udp_fd: posix.fd_t,
    vnet_hdr: bool,
) void {
    const BatchUdp = lib.net.BatchUdp;
    const Offload = lib.net.Offload;

    var tx = BatchUdp.BatchSender{};
    var tun_buf: [Offload.VNET_HDR_LEN + 65535]u8 align(@alignOf(Offload.VirtioNetHdr)) = undefined;
    var encrypt_bufs: [BatchUdp.BATCH_SIZE][1600]u8 = undefined;
    var relay_bufs: [BatchUdp.BATCH_SIZE][lib.nat.Relay.RELAY_FRAME_HEADER_SIZE + lib.nat.Relay.MAX_RELAY_PAYLOAD]u8 = undefined;
    var seg_bufs: [BatchUdp.BATCH_SIZE][1500]u8 = undefined;
    var seg_slices: [BatchUdp.BATCH_SIZE][]u8 = undefined;
    for (0..BatchUdp.BATCH_SIZE) |i| {
        seg_slices[i] = &seg_bufs[i];
    }

    while (running.load(.acquire)) {
        var fds = [_]posix.pollfd{
            .{ .fd = tun_fd, .events = posix.POLL.IN, .revents = 0 },
        };
        _ = posix.poll(&fds, 50) catch continue;

        if (fds[0].revents & posix.POLL.IN != 0) {
            tx.reset();
            var send_idx: usize = 0;
            const batch_now_ns = nowAwakeNs();

            while (send_idx < BatchUdp.BATCH_SIZE) {
                const n = posix.read(tun_fd, &tun_buf) catch break;
                if (n == 0) break;

                if (vnet_hdr) {
                    if (n <= Offload.VNET_HDR_LEN) continue;
                    const vhdr: *const Offload.VirtioNetHdr = @ptrCast(@alignCast(&tun_buf));
                    const ip_data = tun_buf[Offload.VNET_HDR_LEN..n];

                    if (vhdr.gso_type != Offload.GSO_NONE) {
                        var seg_sizes: [BatchUdp.BATCH_SIZE]usize = undefined;
                        const seg_count = Offload.gsoSplit(
                            vhdr.*,
                            ip_data,
                            &seg_slices,
                            &seg_sizes,
                            BatchUdp.BATCH_SIZE - send_idx,
                        );
                        for (0..seg_count) |s| {
                            if (send_idx >= BatchUdp.BATCH_SIZE) break;
                            encryptAndQueue(swim, wg_dev, seg_bufs[s][0..seg_sizes[s]], &encrypt_bufs[send_idx], &relay_bufs[send_idx], &tx, &send_idx, batch_now_ns);
                        }
                    } else {
                        if (ip_data.len < 20) continue;
                        const mutable_data = tun_buf[Offload.VNET_HDR_LEN..n];
                        Offload.completeChecksum(vhdr.*, mutable_data);
                        encryptAndQueue(swim, wg_dev, mutable_data, &encrypt_bufs[send_idx], &relay_bufs[send_idx], &tx, &send_idx, batch_now_ns);
                    }
                } else {
                    if (n < 20) continue;
                    const ip_packet = tun_buf[0..n];
                    encryptAndQueue(swim, wg_dev, ip_packet, &encrypt_bufs[send_idx], &relay_bufs[send_idx], &tx, &send_idx, batch_now_ns);
                }
            }

            _ = tx.flush(udp_fd);
        }
    }
}

/// Encrypt an IPv4 or IPv6 packet and queue it for batch sending.
/// Holds shared `wg_dev.lock` once across lookup, encryption, and endpoint capture (P0-3, P0-6, DP-2).
fn encryptAndQueue(
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    ip_packet: []const u8,
    encrypt_buf: *[1600]u8,
    relay_buf: *[lib.nat.Relay.RELAY_FRAME_HEADER_SIZE + lib.nat.Relay.MAX_RELAY_PAYLOAD]u8,
    tx: *lib.net.BatchUdp.BatchSender,
    send_idx: *usize,
    now_ns: i128,
) void {
    const Endpoint = @import("protocol/messages.zig").Endpoint;
    var identity_key: [32]u8 = undefined;
    var direct_ep: ?Endpoint = null;
    var enc_len: usize = 0;

    {
        wg_dev.lock.lockSharedUncancelable(zio());
        defer wg_dev.lock.unlockShared(zio());
        const slot = wg_dev.lookupByIpPacketLocked(ip_packet) orelse return;
        enc_len = wg_dev.encryptForPeerLocked(slot, ip_packet, encrypt_buf, now_ns) catch return;
        const peer = if (wg_dev.peers[slot]) |*p| p else return;
        identity_key = peer.identity_key;
        direct_ep = peer.endpoint();
    }

    queueWgCiphertext(swim, identity_key, direct_ep, encrypt_buf[0..enc_len], relay_buf, tx, send_idx);
}

fn queueWgCiphertext(
    swim: *lib.discovery.Swim.SwimProtocol,
    identity_key: [32]u8,
    direct_ep: ?@import("protocol/messages.zig").Endpoint,
    payload: []const u8,
    relay_buf: *[lib.nat.Relay.RELAY_FRAME_HEADER_SIZE + lib.nat.Relay.MAX_RELAY_PAYLOAD]u8,
    tx: *lib.net.BatchUdp.BatchSender,
    send_idx: *usize,
) void {
    var target_nat: lib.protocol.Messages.NatType = .unknown;
    var relay_ep: ?@import("protocol/messages.zig").Endpoint = null;
    swim.membership.lock.lockSharedUncancelable(zio());
    if (swim.membership.peers.get(identity_key)) |member| target_nat = member.nat_type;
    relay_ep = relayEndpointForPeer(swim, identity_key);
    swim.membership.lock.unlockShared(zio());

    const relay_available = relay_ep != null;
    if (direct_ep) |ep| {
        const path = lib.nat.Relay.choosePath(swim.our_nat_type, target_nat, true, relay_available);
        if (path == .direct or path == .holepunch or !relay_available) {
            if (ep.addr6 == null) {
                tx.queue(payload, ep.addr, ep.port);
                send_idx.* += 1;
                return;
            }
            if (!relay_available) return;
        }
    }

    if (relay_ep) |ep| {
        if (ep.addr6 != null) return;
        const relay_len = lib.nat.Relay.encodeRelayData(relay_buf, swim.our_pubkey, identity_key, payload) catch return;
        tx.queue(relay_buf[0..relay_len], ep.addr, ep.port);
        send_idx.* += 1;
    }
}

const RX_DECRYPT_BATCH: usize = 128;

/// Build virtio_net_hdr + updated IP/TCP header for a coalesced GSO super-packet.
/// Preserves the final segment's TCP PSH flag and populates the partial pseudo-header
/// checksum expected by VIRTIO_NET_HDR_F_NEEDS_CSUM.
fn prepareCoalescedHeader(
    first_pkt: []const u8,
    last_pkt: []const u8,
    iph_len: usize,
    tcph_len: usize,
    total_len: usize,
    first_seg_payload: usize,
    vhdr_out: *[lib.net.Offload.VNET_HDR_LEN]u8,
    hdr_out: *[120]u8,
) usize {
    const Offload = lib.net.Offload;
    const headers_len = iph_len + tcph_len;
    const ip_version = first_pkt[0] >> 4;

    @memcpy(hdr_out[0..headers_len], first_pkt[0..headers_len]);

    // Preserve PSH (0x08) from the final coalesced segment so interactive TCP streams don't stall.
    hdr_out[iph_len + 13] |= last_pkt[iph_len + 13] & 0x08;

    const protocol: u8 = if (ip_version == 4) first_pkt[9] else first_pkt[6];
    if (ip_version == 4) {
        std.mem.writeInt(u16, hdr_out[2..4], @intCast(total_len), .big);
        hdr_out[10] = 0;
        hdr_out[11] = 0;
        const ip_csum = ~Offload.inetChecksum(hdr_out[0..iph_len], 0);
        std.mem.writeInt(u16, hdr_out[10..12], ip_csum, .big);

        const partial = Offload.pseudoHeaderChecksumFolded(protocol, hdr_out[12..16], hdr_out[16..20], 0);
        std.mem.writeInt(u16, hdr_out[iph_len + 16 ..][0..2], partial, .big);
    } else {
        std.mem.writeInt(u16, hdr_out[4..6], @intCast(total_len - 40), .big);
        const partial = Offload.pseudoHeaderChecksumFolded(protocol, hdr_out[8..24], hdr_out[24..40], 0);
        std.mem.writeInt(u16, hdr_out[iph_len + 16 ..][0..2], partial, .big);
    }

    const vhdr = Offload.makeGSOHeader(
        protocol,
        ip_version == 6,
        @intCast(iph_len),
        @intCast(tcph_len),
        @intCast(first_seg_payload),
    );
    @memcpy(vhdr_out, std.mem.asBytes(&vhdr));
    return headers_len;
}

/// Write decrypted packets to TUN, coalescing consecutive same-flow TCP
/// segments into GSO super-packets via zero-copy scatter-gather `writev`
/// (`[virtio_net_hdr, modified_ip_tcp_hdr, seg0_payload, seg1_payload, ...]`).
/// Eliminates the 64 KiB stack `super_pkt` buffer and payload memcpy while
/// preserving trailing PSH and enforcing GSO segment-size invariants.
fn writeCoalescedToTun(
    tun_dev: *const lib.net.Tun.TunDevice,
    storage: []const [1500]u8,
    lens: []const usize,
    n: usize,
) void {
    const Offload = lib.net.Offload;
    var iovs: [2 + RX_DECRYPT_BATCH]posix.iovec_const = undefined;

    var i: usize = 0;
    while (i < n) {
        const pkt_a = storage[i][0..lens[i]];

        // Try to coalesce consecutive same-flow TCP packets via scatter-gather writev
        if (pkt_a.len >= 40) {
            const ip_version = pkt_a[0] >> 4;
            const iph_len: usize = if (ip_version == 4)
                @as(usize, pkt_a[0] & 0x0F) * 4
            else if (ip_version == 6)
                40
            else
                0;

            if (iph_len >= 20 and pkt_a.len >= iph_len + 20) {
                const tcph_len = @as(usize, pkt_a[iph_len + 12] >> 4) * 4;
                const headers_len = iph_len + tcph_len;
                if (tcph_len >= 20 and headers_len <= 120 and pkt_a.len > headers_len) {
                    const first_seg_payload = pkt_a.len - headers_len;
                    var total_payload = first_seg_payload;
                    var coalesce_end = i;

                    var j: usize = i + 1;
                    while (j < n and (j - i) < RX_DECRYPT_BATCH) : (j += 1) {
                        const prev = storage[coalesce_end][0..lens[coalesce_end]];
                        const curr = storage[j][0..lens[j]];
                        const payload_b = Offload.canCoalesceTCP(prev, curr);
                        if (payload_b == 0) break;
                        // GSO requires all non-final segments == gso_size and final <= gso_size.
                        if (payload_b > first_seg_payload) break;
                        if (headers_len + total_payload + payload_b > 65535) break;

                        total_payload += payload_b;
                        coalesce_end = j;

                        // Shorter segment or trailing PSH must terminate this GSO super-packet.
                        if (payload_b < first_seg_payload or (curr[iph_len + 13] & 0x08) != 0) break;
                    }

                    if (coalesce_end > i) {
                        const total_len = headers_len + total_payload;
                        var vhdr_bytes: [Offload.VNET_HDR_LEN]u8 = undefined;
                        var hdr_buf: [120]u8 = undefined;
                        const last_pkt = storage[coalesce_end][0..lens[coalesce_end]];
                        _ = prepareCoalescedHeader(
                            pkt_a,
                            last_pkt,
                            iph_len,
                            tcph_len,
                            total_len,
                            first_seg_payload,
                            &vhdr_bytes,
                            &hdr_buf,
                        );

                        iovs[0] = .{ .base = &vhdr_bytes, .len = Offload.VNET_HDR_LEN };
                        iovs[1] = .{ .base = &hdr_buf, .len = headers_len };
                        var iov_count: usize = 2;
                        var k: usize = i;
                        while (k <= coalesce_end) : (k += 1) {
                            const seg = storage[k][0..lens[k]];
                            const seg_payload = seg[headers_len..];
                            iovs[iov_count] = .{ .base = seg_payload.ptr, .len = seg_payload.len };
                            iov_count += 1;
                        }
                        writevFdNoErr(tun_dev.fd, iovs[0..iov_count]);

                        i = coalesce_end + 1;
                        continue;
                    }
                }
            }
        }

        // Not coalesceable — write individually with GSO_NONE
        var vhdr_bytes = std.mem.zeroes([Offload.VNET_HDR_LEN]u8);
        var iov = [_]posix.iovec_const{
            .{ .base = &vhdr_bytes, .len = Offload.VNET_HDR_LEN },
            .{ .base = pkt_a.ptr, .len = pkt_a.len },
        };
        writevFdNoErr(tun_dev.fd, iov[0..]);
        i += 1;
    }
}

/// Flush all currently buffered decrypted packets to the Linux TUN device and reset `n_decrypted`.
fn flushDecryptedToTun(
    tun_dev: *const lib.net.Tun.TunDevice,
    storage: []const [1500]u8,
    lens: []const usize,
    n_decrypted: *usize,
) void {
    const count = n_decrypted.*;
    if (count == 0) return;
    if (tun_dev.vnet_hdr) {
        writeCoalescedToTun(tun_dev, storage, lens, count);
    } else {
        for (0..count) |d| {
            writeFdNoErr(tun_dev.fd, storage[d][0..lens[d]]);
        }
    }
    n_decrypted.* = 0;
}

/// Check service policy while avoiding membership lock + org lookup whenever
/// the filter is allow-all or has no org-scoped policies (DP-2).
inline fn serviceFilterAllowsPacket(
    sf: *const lib.services.Policy.ServiceFilter,
    membership: *lib.discovery.Membership.MembershipTable,
    identity_key: [32]u8,
    ip_pkt: []const u8,
) bool {
    if (sf.isAllowAll()) return true;
    const org_pk = if (sf.hasOrgPolicies()) orgPubkeyLocked(membership, identity_key) else null;
    return sf.allowPacket(identity_key, org_pk, ip_pkt);
}

/// Read a peer's org pubkey from the membership table under a shared lock.
/// SECURITY (H7): data-plane worker threads read membership while the SWIM thread
/// may be rehashing `peers` (peers.put); the read lock prevents a freed-bucket UAF.
fn orgPubkeyLocked(membership: *lib.discovery.Membership.MembershipTable, identity_key: [32]u8) ?[32]u8 {
    membership.lock.lockSharedUncancelable(zio());
    defer membership.lock.unlockShared(zio());
    return if (membership.peers.getPtr(identity_key)) |mp| mp.org_pubkey else null;
}

fn relayEndpointForPeer(
    swim: *lib.discovery.Swim.SwimProtocol,
    target_pubkey: [32]u8,
) ?@import("protocol/messages.zig").Endpoint {
    const relay = lib.nat.Relay.selectRelayForPair(&swim.membership.peers, swim.our_pubkey, target_pubkey) orelse return null;
    return relay.gossip_endpoint orelse relay.public_endpoint;
}

fn sendRelayFrameToEndpoint(
    swim: *lib.discovery.Swim.SwimProtocol,
    udp_sock: *lib.net.Udp.UdpSocket,
    target_pubkey: [32]u8,
    payload: []const u8,
    relay_endpoint: @import("protocol/messages.zig").Endpoint,
) bool {
    var relay_buf: [lib.nat.Relay.RELAY_FRAME_HEADER_SIZE + lib.nat.Relay.MAX_RELAY_PAYLOAD]u8 = undefined;
    const relay_len = lib.nat.Relay.encodeRelayData(&relay_buf, swim.our_pubkey, target_pubkey, payload) catch return false;
    _ = udp_sock.sendToEndpoint(relay_buf[0..relay_len], relay_endpoint) catch return false;
    return true;
}

fn sendWgCiphertextToPeer(
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    udp_sock: *lib.net.Udp.UdpSocket,
    target_pubkey: [32]u8,
    payload: []const u8,
    preferred_relay: ?@import("protocol/messages.zig").Endpoint,
) bool {
    const Endpoint = @import("protocol/messages.zig").Endpoint;
    if (preferred_relay) |ep| {
        return sendRelayFrameToEndpoint(swim, udp_sock, target_pubkey, payload, ep);
    }

    // Snapshot peer endpoint under wg_dev.lock BEFORE locking membership (consistent lock order).
    var direct_ep: ?Endpoint = null;
    {
        wg_dev.lock.lockSharedUncancelable(zio());
        defer wg_dev.lock.unlockShared(zio());
        if (wg_dev.findByIdentity(target_pubkey)) |slot| {
            if (wg_dev.peers[slot]) |peer| {
                direct_ep = peer.endpoint();
            }
        }
    }

    var relay_ep: ?Endpoint = null;
    var target_nat: lib.protocol.Messages.NatType = .unknown;
    var has_member = false;
    {
        swim.membership.lock.lockSharedUncancelable(zio());
        defer swim.membership.lock.unlockShared(zio());
        relay_ep = relayEndpointForPeer(swim, target_pubkey);
        if (swim.membership.peers.get(target_pubkey)) |member| {
            target_nat = member.nat_type;
            has_member = true;
        }
    }

    const relay_available = relay_ep != null;
    if (direct_ep) |ep| {
        const path: lib.nat.Relay.RelayPath = if (has_member)
            lib.nat.Relay.choosePath(swim.our_nat_type, target_nat, true, relay_available)
        else
            .direct;
        if (path == .direct or path == .holepunch or !relay_available) {
            _ = udp_sock.sendToEndpoint(payload, ep) catch return false;
            return true;
        }
    }

    if (relay_ep) |ep| {
        return sendRelayFrameToEndpoint(swim, udp_sock, target_pubkey, payload, ep);
    }
    return false;
}

fn sendWgCiphertextForSlot(
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    udp_sock: *lib.net.Udp.UdpSocket,
    slot: usize,
    payload: []const u8,
) bool {
    const identity_key: [32]u8 = blk: {
        wg_dev.lock.lockSharedUncancelable(zio());
        defer wg_dev.lock.unlockShared(zio());
        const peer = wg_dev.peers[slot] orelse return false;
        break :blk peer.identity_key;
    };
    return sendWgCiphertextToPeer(swim, wg_dev, udp_sock, identity_key, payload, null);
}

const WG_MAINTENANCE_INTERVAL_NS: i128 = std.time.ns_per_s; // 1 second

/// Periodic WireGuard tunnel maintenance (P0-5):
///   1. Expires and zeroes stale `previous_tunnel` / `next_tunnel` past REJECT_AFTER_TIME (180s)
///      (promoting a valid `next_tunnel` if `active_tunnel` expired), and
///   2. Initiates 120s proactive rekey handshakes (respecting the 5s per-peer rate limit)
///      for peers whose active tunnel reached REKEY_AFTER_TIME (120s) or REKEY_AFTER_MESSAGES.
/// Generated 148-byte handshake initiations are transmitted to each peer's current endpoint
/// or relay outside `wg_dev.lock`. Returns the number of rekey initiations generated.
fn tickWgRekeyAndExpiry(
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    udp_sock: *lib.net.Udp.UdpSocket,
    now_ns: i128,
) usize {
    var rekey_buf: [lib.wireguard.Device.MAX_PEERS]lib.wireguard.Device.RekeyInitiation = undefined;
    const count = wg_dev.tickRekey(&rekey_buf, now_ns);
    for (rekey_buf[0..count]) |*entry| {
        const init_bytes = std.mem.asBytes(&entry.initiation);
        _ = sendWgCiphertextToPeer(swim, wg_dev, udp_sock, entry.identity_key, init_bytes, null);
    }
    return count;
}

/// Initiate WireGuard handshakes for peers that currently lack a live active tunnel
/// without holding `wg_dev.lock` across network I/O.
fn initiateMissingTunnels(
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    udp_sock: *lib.net.Udp.UdpSocket,
    now_ns: i128,
) void {
    var missing: [lib.wireguard.Device.MAX_PEERS]usize = undefined;
    var n_missing: usize = 0;
    {
        wg_dev.lock.lockSharedUncancelable(zio());
        defer wg_dev.lock.unlockShared(zio());
        for (&wg_dev.peers, 0..) |*slot, i| {
            if (slot.*) |*peer| {
                const has_live = if (peer.active_tunnel) |*t| t.isValidAt(now_ns) else false;
                if (!has_live) {
                    missing[n_missing] = i;
                    n_missing += 1;
                }
            }
        }
    }
    for (missing[0..n_missing]) |slot| {
        if (wg_dev.initiateHandshakeAt(slot, now_ns)) |init_msg| {
            const init_bytes = std.mem.asBytes(&init_msg);
            _ = sendWgCiphertextForSlot(swim, wg_dev, udp_sock, slot, init_bytes);
        } else |_| {}
    }
}

fn processRelayedWgPacket(
    frame: lib.nat.Relay.DecodedRelayData,
    relay_endpoint: @import("protocol/messages.zig").Endpoint,
    wg_dev: *lib.wireguard.Device.WgDevice,
    swim: *lib.discovery.Swim.SwimProtocol,
    udp_sock: *lib.net.Udp.UdpSocket,
    stdout: std.Io.File,
    decrypt_storage: [][1500]u8,
    decrypt_lens: []usize,
    n_decrypted: *usize,
    service_filter: *const lib.services.Policy.ServiceFilter,
    batch_now_ns: i128,
) void {
    if (!swim.isAllowedRelayParticipant(frame.sender_pubkey)) return;
    if (!swim.isAllowedRelayParticipant(frame.target_pubkey)) return;
    if (!swim.relay_limiter.allow(frame.sender_pubkey, batch_now_ns)) return;

    const Device = lib.wireguard.Device;
    switch (Device.PacketType.classify(frame.payload)) {
        .wg_transport => {
            if (n_decrypted.* < decrypt_storage.len) {
                if (wg_dev.decryptTransportWithTime(frame.payload, &decrypt_storage[n_decrypted.*], batch_now_ns)) |result| {
                    if (result.len > 0 and serviceFilterAllowsPacket(service_filter, swim.membership, result.identity_key, decrypt_storage[n_decrypted.*][0..result.len])) {
                        decrypt_lens[n_decrypted.*] = result.len;
                        n_decrypted.* += 1;
                    }
                } else |_| {}
            }
        },
        .wg_handshake_init => {
            if (frame.payload.len >= @sizeOf(lib.wireguard.Noise.HandshakeInitiation)) {
                const msg: *const lib.wireguard.Noise.HandshakeInitiation = @ptrCast(@alignCast(frame.payload.ptr));
                if (wg_dev.handleInitiationAt(msg, relay_endpoint.addr, batch_now_ns)) |hs_result| {
                    const resp_bytes = std.mem.asBytes(&hs_result.response);
                    _ = sendWgCiphertextToPeer(swim, wg_dev, udp_sock, frame.sender_pubkey, resp_bytes, relay_endpoint);
                    writeFormatted(stdout, "  WG handshake: responded via relay\n", .{}) catch {};
                } else |_| {}
            }
        },
        .wg_handshake_resp => {
            if (frame.payload.len >= @sizeOf(lib.wireguard.Noise.HandshakeResponse)) {
                const msg: *const lib.wireguard.Noise.HandshakeResponse = @ptrCast(@alignCast(frame.payload.ptr));
                if (wg_dev.handleResponseWithTime(msg, batch_now_ns)) |_| {
                    writeFormatted(stdout, "  WG handshake: completed via relay\n", .{}) catch {};
                } else |_| {}
            }
        },
        .swim => {
            if (frame.payload.len > 0 and frame.payload[0] == 0x50) {
                swim.feedPacketEndpoint(frame.payload, relay_endpoint);
            }
        },
        .wg_cookie, .stun, .unknown => {},
    }
}

/// Parallel decrypt worker: pulls encrypted transport packets from the DecryptQueue,
/// decrypts them using wg_dev.decryptTransport (thread-safe via replay_lock), and writes
/// plaintext to TUN. This parallelizes the download path across N cores.
///
/// Each worker has its own TUN queue fd for parallel writev calls.
fn decryptRxWorker(
    running: *const std.atomic.Value(bool),
    wg_dev: *lib.wireguard.Device.WgDevice,
    tun_dev_ptr: *const lib.net.Tun.TunDevice,
    tun_fd: posix.fd_t,
    decrypt_q: *lib.net.Pipeline.DecryptQueue,
    service_filter: *const lib.services.Policy.ServiceFilter,
    membership: *lib.discovery.Membership.MembershipTable,
) void {
    const Offload = lib.net.Offload;

    // Per-worker private packet + decrypt buffers (copy-out prevents slot-reuse races)
    var pkt_buf: [2048]u8 = undefined;
    var out_buf: [1500]u8 = undefined;

    while (running.load(.acquire)) {
        const pkt_len = decrypt_q.pop(&pkt_buf) orelse break; // null = closed

        if (wg_dev.decryptTransportWithTime(pkt_buf[0..pkt_len], &out_buf, nowAwakeNs())) |dec| {
            if (dec.len == 0) continue; // WireGuard keepalive (already promoted next_tunnel if needed)
            // Service filter: check access before TUN write (IPv4 + IPv6, M5).
            if (!serviceFilterAllowsPacket(service_filter, membership, dec.identity_key, out_buf[0..dec.len])) continue;

            // Write decrypted packet to TUN
            if (tun_dev_ptr.vnet_hdr) {
                var vhdr_bytes = std.mem.zeroes([Offload.VNET_HDR_LEN]u8);
                var iov = [_]posix.iovec_const{
                    .{ .base = &vhdr_bytes, .len = Offload.VNET_HDR_LEN },
                    .{ .base = out_buf[0..dec.len].ptr, .len = dec.len },
                };
                writevFdNoErr(tun_fd, iov[0..]);
            } else {
                writeFdNoErr(tun_fd, out_buf[0..dec.len]);
            }
        } else |_| {}
    }
}

/// Process a single incoming UDP packet: classify and dispatch to the appropriate handler.
/// Shared by both GRO (single coalesced buffer) and legacy batch (recvmmsg) receive paths.
/// Re-reads authorized_keys/, trusted_orgs/, revoked/, services/, and node.cert
/// on SIGHUP or the owner's control RELOAD, on the event loop. A read failure
/// keeps the current lists/policy. Enforcement only ever tightens: a node that
/// enforced trust keeps enforcing even if its lists become empty.
const TrustReload = struct {
    allocator: std.mem.Allocator,
    config_dir: []const u8,
    stdout: std.Io.File,
    service_filter: ?*lib.services.Policy.ServiceFilter = null,
    use_kernel_wg: bool = false,
    open_mode: bool = false,

    fn run(raw: *anyopaque, swim: *lib.discovery.Swim.SwimProtocol) void {
        const self: *TrustReload = @ptrCast(@alignCast(raw));
        self.reload(swim) catch |err| {
            writeFormatted(self.stdout, "  trust reload failed ({s}); keeping the current lists\n", .{@errorName(err)}) catch {};
        };
    }

    fn reload(self: *TrustReload, swim: *lib.discovery.Swim.SwimProtocol) !void {
        var peer_count: usize = 0;
        var org_count: usize = 0;
        var revoke_count: usize = 0;

        if (!self.open_mode) {
            const Trust = lib.identity.Trust;
            const peers = try Trust.loadAuthorizedKeys(self.allocator, self.config_dir);
            defer {
                for (peers) |peer| self.allocator.free(peer.name);
                self.allocator.free(peers);
            }
            const orgs = try Trust.loadTrustedOrgs(self.allocator, self.config_dir);
            defer {
                for (orgs) |org| self.allocator.free(org.name);
                self.allocator.free(orgs);
            }
            const revokes = try lib.identity.Org.loadOrgRevocations(self.allocator, self.config_dir);
            defer self.allocator.free(revokes);

            const keys = try self.allocator.alloc([32]u8, peers.len);
            defer self.allocator.free(keys);
            for (peers, keys) |peer, *key| key.* = peer.public_key.toBytes();
            const org_keys = try self.allocator.alloc([32]u8, orgs.len);
            defer self.allocator.free(org_keys);
            for (orgs, org_keys) |org, *key| key.* = org.public_key;

            swim.replaceTrust(keys, org_keys);
            if (!swim.enforce_trust and (keys.len > 0 or org_keys.len > 0)) swim.enableTrust();
            swim.replaceRevocations(revokes);

            peer_count = keys.len;
            org_count = org_keys.len;
            revoke_count = revokes.len;
        }

        // Our own certificate may have been renewed or deleted.
        const cert_path = try std.fs.path.join(self.allocator, &.{ self.config_dir, "node.cert" });
        defer self.allocator.free(cert_path);
        if (lib.identity.Org.loadCertificate(self.allocator, cert_path)) |cert| {
            var wire: [lib.protocol.Messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
            cert.serialize(&wire);
            swim.setOrgCert(wire);
        } else |err| switch (err) {
            error.FileNotFound => {
                if (swim.our_org_cert != null) {
                    swim.clearOrgCert();
                    writeFormatted(self.stdout, "  org cert cleared (node.cert removed)\n", .{}) catch {};
                }
            },
            else => {
                writeFormatted(self.stdout, "  org cert reload failed ({s}); keeping current certificate\n", .{@errorName(err)}) catch {};
            },
        }

        // Reload services/ policies safely; reject malformed/incompatible reloads without losing good policy.
        var services_reloaded = false;
        if (self.service_filter) |sf| {
            const ServicePolicy = lib.services.Policy;
            var policy_diag = ServicePolicy.LoadDiagnostics{};
            if (ServicePolicy.ServiceFilter.loadFromDir(self.config_dir, &policy_diag)) |loaded_filter| {
                var next_filter = loaded_filter;
                next_filter.resolveAliases(self.config_dir);
                next_filter.resolveOrgNames(self.config_dir);
                if (self.use_kernel_wg and !next_filter.isAllowAll()) {
                    writeFormatted(
                        self.stdout,
                        "  service policy reload rejected: --kernel mode bypasses userspace services/ policies; keeping current policy\n",
                        .{},
                    ) catch {};
                } else {
                    sf.* = next_filter;
                    services_reloaded = true;
                }
            } else |err| {
                writeFormatted(
                    self.stdout,
                    "  service policy reload failed ({f}: {s}); keeping current policy\n",
                    .{ &policy_diag, @errorName(err) },
                ) catch {};
            }
        }

        if (!self.open_mode) {
            try writeFormatted(self.stdout, "  trust reloaded: {d} authorized peer(s), {d} trusted org(s), {d} revocation(s){s}\n", .{
                peer_count,
                org_count,
                revoke_count,
                if (services_reloaded) @as([]const u8, ", services reloaded") else @as([]const u8, ""),
            });
        } else if (services_reloaded) {
            try self.stdout.writeStreamingAll(zio(), "  services policy reloaded\n");
        }
    }
};

/// `meshguard up` relay options.
const RelayFlags = struct {
    relay: bool = false,
    opaque_relay: bool = false,
    delivery_status: bool = true,
    reply_pps: ?u32 = null,
    max_clients: ?u32 = null,
    client_pps: ?f64 = null,
    client_kbps: ?f64 = null,
    forward_pps: ?f64 = null,
    trusted_handshake_source: ?[16]u8 = null,
    legacy_wg_binding: bool = false,

    /// Consumes a relay flag at `args[i.*]` (and its value). Returns false
    /// for anything else.
    fn parse(self: *RelayFlags, args: []const []const u8, i: *usize) !bool {
        const arg = args[i.*];
        if (std.mem.eql(u8, arg, "--relay")) {
            self.relay = true;
            return true;
        }
        if (std.mem.eql(u8, arg, "--legacy-wg-binding")) {
            self.legacy_wg_binding = true;
            return true;
        }
        if (std.mem.eql(u8, arg, "--opaque")) {
            self.opaque_relay = true;
            self.relay = true;
            return true;
        }
        if (std.mem.eql(u8, arg, "--no-delivery-status")) {
            self.delivery_status = false;
            return true;
        }
        const takes_value = std.mem.eql(u8, arg, "--max-clients") or std.mem.eql(u8, arg, "--client-pps") or
            std.mem.eql(u8, arg, "--client-kbps") or std.mem.eql(u8, arg, "--forward-pps") or
            std.mem.eql(u8, arg, "--trusted-handshake-source") or std.mem.eql(u8, arg, "--reply-pps");
        if (!takes_value) return false;
        if (i.* + 1 >= args.len) return error.MissingValue;
        const value = args[i.* + 1];
        if (std.mem.eql(u8, arg, "--max-clients")) {
            const n = try std.fmt.parseInt(u32, value, 10);
            if (n < 16 or n > 1 << 20) return error.OutOfRange;
            self.max_clients = n;
        } else if (std.mem.eql(u8, arg, "--reply-pps")) {
            const n = try std.fmt.parseInt(u32, value, 10);
            if (n < 10 or n > 1_000_000) return error.OutOfRange;
            self.reply_pps = n;
        } else if (std.mem.eql(u8, arg, "--trusted-handshake-source")) {
            var addr = std.mem.zeroes([16]u8);
            if (parseIpv4(value)) |v4| {
                addr[0..4].* = v4;
            } else if (parseIpv6Endpoint(value, 0)) |v6| {
                addr = v6.addr6 orelse return error.InvalidAddress;
            } else return error.InvalidAddress;
            self.trusted_handshake_source = addr;
        } else {
            const n = try std.fmt.parseFloat(f64, value);
            if (!(n > 0) or n > 1e9) return error.OutOfRange;
            if (std.mem.eql(u8, arg, "--client-pps")) self.client_pps = n;
            if (std.mem.eql(u8, arg, "--client-kbps")) self.client_kbps = n;
            if (std.mem.eql(u8, arg, "--forward-pps")) self.forward_pps = n;
        }
        i.* += 1;
        return true;
    }

    /// Relays get room for many clients; other daemons keep a small table
    /// for the few clients that may use them.
    fn config(self: RelayFlags) lib.relay.Core.Config {
        var c = lib.relay.Core.Config{};
        if (!self.relay) {
            c.max_clients = 1024;
            c.max_unproven = 256;
            c.max_claims = 2048;
            c.max_handshake_sources = 1024;
        }
        if (self.max_clients) |n| {
            c.max_clients = n;
            c.max_unproven = @max(16, n / 4);
            c.max_claims = n * 2;
            c.max_handshake_sources = @max(64, n / 2);
        }
        if (self.client_pps) |n| {
            c.client_pps = n;
            c.client_burst = n * 2;
        }
        if (self.client_kbps) |n| {
            c.client_bytes_per_s = n * 1024;
            c.client_byte_burst = n * 2048;
        }
        if (self.forward_pps) |n| {
            c.forward_pps = n;
            c.forward_burst = n / 5;
        }
        c.trusted_handshake_source = self.trusted_handshake_source;
        c.legacy_wg_binding = self.legacy_wg_binding;
        return c;
    }
};

fn processIncomingPacket(
    pkt: []const u8,
    sender_addr: [4]u8,
    sender_port: u16,
    wg_dev: *lib.wireguard.Device.WgDevice,
    swim: *lib.discovery.Swim.SwimProtocol,
    udp_sock: *lib.net.Udp.UdpSocket,
    stdout: std.Io.File,
    decrypt_storage: [][1500]u8,
    decrypt_lens: []usize,
    n_decrypted: *usize,
    service_filter: *const lib.services.Policy.ServiceFilter,
    batch_now_ns: i128,
) void {
    const Device = lib.wireguard.Device;

    if (pkt.len > 0 and pkt[0] == @backingInt(lib.protocol.Messages.MessageType.relay_data)) {
        const relay_endpoint = @import("protocol/messages.zig").Endpoint.initV4(sender_addr, sender_port);
        if (lib.nat.Relay.decodeRelayData(pkt)) |frame| {
            if (std.mem.eql(u8, &frame.target_pubkey, &swim.our_pubkey)) {
                processRelayedWgPacket(
                    frame,
                    relay_endpoint,
                    wg_dev,
                    swim,
                    udp_sock,
                    stdout,
                    decrypt_storage,
                    decrypt_lens,
                    n_decrypted,
                    service_filter,
                    batch_now_ns,
                );
            } else {
                swim.feedPacket(pkt, sender_addr, sender_port);
            }
        } else |_| {
            swim.feedPacket(pkt, sender_addr, sender_port);
        }
        return;
    }

    const pkt_type = Device.PacketType.classify(pkt);
    // Optimization: Extract dominant data-plane case to explicit if branch
    if (pkt_type == .wg_transport) {
        if (n_decrypted.* < decrypt_storage.len) {
            if (wg_dev.decryptTransportWithTime(pkt, &decrypt_storage[n_decrypted.*], batch_now_ns)) |result| {
                if (result.len > 0 and serviceFilterAllowsPacket(service_filter, swim.membership, result.identity_key, decrypt_storage[n_decrypted.*][0..result.len])) {
                    decrypt_lens[n_decrypted.*] = result.len;
                    n_decrypted.* += 1;
                }
            } else |_| {}
        }
    } else switch (pkt_type) {
        .wg_handshake_init => {
            if (pkt.len >= @sizeOf(lib.wireguard.Noise.HandshakeInitiation)) {
                const msg: *const lib.wireguard.Noise.HandshakeInitiation = @ptrCast(@alignCast(pkt.ptr));
                const source = lib.protocol.Messages.Endpoint.initV4(sender_addr, sender_port);
                if (wg_dev.handleInitiationFromEndpointAt(msg, source, batch_now_ns)) |hs_result| {
                    _ = swim.confirmAuthenticatedEndpoint(hs_result.identity_key, source);
                    const resp_bytes = std.mem.asBytes(&hs_result.response);
                    _ = udp_sock.sendTo(resp_bytes, sender_addr, sender_port) catch 0;
                    writeFormatted(stdout, "  WG handshake: responded to initiation\n", .{}) catch {};
                } else |err| switch (err) {
                    // Not one of our WireGuard peers: a relay client proving its
                    // endpoint. The relay core has its own limits.
                    error.UnknownPeer, error.HandshakeRateLimited => _ = swim.answerRelayInitiation(pkt, source),
                    else => {},
                }
            }
        },
        .wg_handshake_resp => {
            if (pkt.len >= @sizeOf(lib.wireguard.Noise.HandshakeResponse)) {
                const msg: *const lib.wireguard.Noise.HandshakeResponse = @ptrCast(@alignCast(pkt.ptr));
                const source = lib.protocol.Messages.Endpoint.initV4(sender_addr, sender_port);
                if (wg_dev.handleResponseFromEndpointAt(msg, source, batch_now_ns)) |result| {
                    _ = swim.confirmAuthenticatedEndpoint(result.identity_key, source);
                    writeFormatted(stdout, "  WG handshake: completed with peer\n", .{}) catch {};
                } else |_| {}
            }
        },
        .wg_transport => unreachable,
        .wg_cookie => {},
        .stun => swim.feedPacket(pkt, sender_addr, sender_port),
        .swim => swim.feedPacket(pkt, sender_addr, sender_port),
        .unknown => {},
    }
}

/// Process a GRO-coalesced UDP datagram on Linux:
/// - Acquires `wg_dev.lock` shared ONCE per contiguous run of WireGuard Type 4
///   transport segments via `wg_dev.decryptTransportLocked(..., batch_now_ns)`
///   (handling `active_tunnel`, `previous_tunnel` handover, and `next_tunnel`
///   confirmation with zero per-packet clock syscalls).
/// - Promotes any confirmed `next_tunnel` via `wg_dev.promoteNextTunnel` AFTER
///   releasing the shared lock (preventing RwLock upgrade deadlocks).
/// - Flushes `decrypt_storage` to TUN whenever full so GRO bursts >128 segments
///   NEVER silently drop packets (DP-3).
/// - Dispatches non-transport segments (handshakes, SWIM, STUN, relay_data) via
///   `processIncomingPacket`.
fn processGroDatagram(
    data: []const u8,
    segment_size: u16,
    sender_addr: [4]u8,
    sender_port: u16,
    wg_dev: *lib.wireguard.Device.WgDevice,
    swim: *lib.discovery.Swim.SwimProtocol,
    udp_sock: *lib.net.Udp.UdpSocket,
    tun_dev: *const lib.net.Tun.TunDevice,
    stdout: std.Io.File,
    decrypt_storage: [][1500]u8,
    decrypt_lens: []usize,
    n_decrypted: *usize,
    service_filter: *const lib.services.Policy.ServiceFilter,
    batch_now_ns: i128,
) void {
    const total_bytes = data.len;
    if (total_bytes == 0) return;
    const seg_size: usize = if (segment_size > 0) segment_size else total_bytes;

    const PendingPromotion = struct { slot: usize, index: u32 };
    var promotions: [lib.wireguard.Device.MAX_PEERS]PendingPromotion = undefined;

    var offset: usize = 0;
    while (offset < total_bytes) {
        const remaining = total_bytes - offset;
        const pkt_len = @min(seg_size, remaining);
        const first_pkt = data[offset..][0..pkt_len];

        // Fast path: WireGuard Type 4 transport packet batch under ONE shared wg_dev.lock
        // and ONE post-AEAD replay_lock per contiguous same-tunnel run (DP-2 + W4-DP3).
        if (first_pkt.len >= 32 and std.mem.readInt(u32, first_pkt[0..4], .little) == 4) {
            if (n_decrypted.* >= decrypt_storage.len) {
                flushDecryptedToTun(tun_dev, decrypt_storage, decrypt_lens, n_decrypted);
            }

            const StagedPkt = struct {
                counter: u64,
                len: u16,
                storage_idx: u16, // sentinel 0xFFFF if keepalive / source-spoofed / filtered
                can_promote: bool,
            };
            const MAX_REPLAY_RUN: usize = 64;

            var n_promotions: usize = 0;
            var need_fallback = false;
            {
                wg_dev.lock.lockSharedUncancelable(zio());
                defer wg_dev.lock.unlockShared(zio());

                while (offset < total_bytes and n_decrypted.* < decrypt_storage.len) {
                    const rem0 = total_bytes - offset;
                    const len0 = @min(seg_size, rem0);
                    const pkt0 = data[offset..][0..len0];

                    if (pkt0.len < 32 or std.mem.readInt(u32, pkt0[0..4], .little) != 4) {
                        need_fallback = true;
                        break;
                    }

                    const run_recv_idx = std.mem.readInt(u32, pkt0[4..8], .little);
                    const resolved = wg_dev.resolveTransportTunnelLocked(run_recv_idx) catch {
                        offset += len0;
                        continue;
                    };

                    var staged: [MAX_REPLAY_RUN]StagedPkt = undefined;
                    var n_staged: usize = 0;
                    const base_slot = n_decrypted.*;
                    var next_slot = base_slot;

                    // Stage 1: AEAD authenticate + decrypt contiguous same-recv_idx segments
                    // without acquiring replay_lock (W1: invalid-MAC packets never enter `staged`).
                    while (offset < total_bytes and next_slot < decrypt_storage.len and n_staged < MAX_REPLAY_RUN) {
                        const rem = total_bytes - offset;
                        const len = @min(seg_size, rem);
                        const pkt = data[offset..][0..len];

                        if (pkt.len < 32 or std.mem.readInt(u32, pkt[0..4], .little) != 4) {
                            need_fallback = true;
                            break;
                        }
                        if (std.mem.readInt(u32, pkt[4..8], .little) != run_recv_idx) {
                            break;
                        }
                        offset += len;

                        const dec = resolved.tun.decryptWithoutReplayLock(pkt, &decrypt_storage[next_slot], batch_now_ns) catch continue;
                        const source_ok = lib.wireguard.Device.WgDevice.innerSourceAllowedForPeer(
                            resolved.peer,
                            decrypt_storage[next_slot][0..dec.len],
                        );
                        const keep_for_tun = dec.len > 0 and source_ok and
                            serviceFilterAllowsPacket(
                                service_filter,
                                swim.membership,
                                resolved.peer.identity_key,
                                decrypt_storage[next_slot][0..dec.len],
                            );

                        if (keep_for_tun) {
                            staged[n_staged] = .{
                                .counter = dec.counter,
                                .len = @intCast(dec.len),
                                .storage_idx = @intCast(next_slot),
                                .can_promote = true,
                            };
                            next_slot += 1;
                        } else {
                            staged[n_staged] = .{
                                .counter = dec.counter,
                                .len = 0,
                                .storage_idx = 0xFFFF,
                                .can_promote = source_ok,
                            };
                        }
                        n_staged += 1;
                    }

                    // Stage 2: Commit all AEAD-authenticated counters under ONE replay_lock.
                    if (n_staged > 0) {
                        var write_slot = base_slot;
                        var any_accepted = false;
                        var should_promote = false;
                        {
                            resolved.tun.replay_lock.lockUncancelable(zio());
                            defer resolved.tun.replay_lock.unlock(zio());

                            for (staged[0..n_staged]) |s| {
                                if (!resolved.tun.commitReplayLocked(s.counter)) continue;
                                any_accepted = true;
                                if (resolved.matched_next and s.can_promote) {
                                    should_promote = true;
                                }
                                if (s.storage_idx != 0xFFFF) {
                                    const src_slot: usize = s.storage_idx;
                                    if (write_slot != src_slot) {
                                        @memcpy(decrypt_storage[write_slot][0..s.len], decrypt_storage[src_slot][0..s.len]);
                                    }
                                    decrypt_lens[write_slot] = s.len;
                                    write_slot += 1;
                                }
                            }
                        }

                        if (any_accepted) {
                            resolved.tun.touchRecv(batch_now_ns);
                        }
                        n_decrypted.* = write_slot;

                        if (should_promote) {
                            var seen = false;
                            for (promotions[0..n_promotions]) |p| {
                                if (p.slot == resolved.slot and p.index == run_recv_idx) {
                                    seen = true;
                                    break;
                                }
                            }
                            if (!seen and n_promotions < promotions.len) {
                                promotions[n_promotions] = .{ .slot = resolved.slot, .index = run_recv_idx };
                                n_promotions += 1;
                            }
                        }
                    }

                    if (need_fallback) break;
                }
            }

            // Promote any confirmed `next_tunnel`s AFTER releasing the shared lock.
            for (promotions[0..n_promotions]) |p| {
                wg_dev.promoteNextTunnel(p.slot, p.index, batch_now_ns);
            }

            // If the decrypt batch filled mid-GRO datagram, flush outside wg_dev.lock and continue!
            if (n_decrypted.* >= decrypt_storage.len) {
                flushDecryptedToTun(tun_dev, decrypt_storage, decrypt_lens, n_decrypted);
            }
            if (!need_fallback) continue;
        }

        // Standard single-packet path (handshakes, SWIM, STUN, relay_data)
        if (n_decrypted.* >= decrypt_storage.len) {
            flushDecryptedToTun(tun_dev, decrypt_storage, decrypt_lens, n_decrypted);
        }
        const rem = total_bytes - offset;
        const len = @min(seg_size, rem);
        processIncomingPacket(
            data[offset..][0..len],
            sender_addr,
            sender_port,
            wg_dev,
            swim,
            udp_sock,
            stdout,
            decrypt_storage,
            decrypt_lens,
            n_decrypted,
            service_filter,
            batch_now_ns,
        );
        offset += len;
    }
}

/// Windows event loop — single-threaded WG data plane + SWIM gossip.
///
/// Architecture:
///   1. Poll UDP socket → classify incoming packets (WG handshake/transport, SWIM, STUN)
///   2. Decrypt WG transport → service filter → write plaintext to Wintun
///   3. Poll Wintun → read outbound IP packets → route by mesh IP → encrypt → UDP send
///   4. SWIM tick for gossip, failure detection, and NAT traversal
///   5. Periodic handshake initiation for peers without active tunnels
///   6. Control socket polling for status queries
fn windowsEventLoop(
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    udp_sock: *lib.net.Udp.UdpSocket,
    tun_dev: *lib.net.Wintun.WintunDevice,
    stdout: std.Io.File,
    service_filter: *const lib.services.Policy.ServiceFilter,
    control_socket: *lib.services.Control.ControlSocket,
) !void {
    var tun_buf: [65536]u8 = undefined;
    var udp_recv_buf: [lib.nat.Relay.MAX_RELAY_DATAGRAM]u8 = undefined;
    var decrypt_storage: [64][1500]u8 = undefined;
    var decrypt_lens: [64]usize = undefined;
    var encrypt_buf: [2048]u8 = undefined; // 16B header + 1500B payload + 16B poly1305 tag
    var last_handshake_check_ns: i128 = 0;
    var last_rekey_tick_ns: i128 = nowAwakeNs();

    while (swim.running.load(.acquire)) {
        const now_ns = nowAwakeNs();

        // ─── 1. Process incoming UDP packets (WG + SWIM multiplexed) ───
        // Drain up to 64 packets per iteration — fully non-blocking
        var udp_count: u32 = 0;
        var n_decrypted: usize = 0;
        while (udp_count < 64) : (udp_count += 1) {
            const recv = (udp_sock.recvFrom(&udp_recv_buf) catch break) orelse break;
            const pkt = recv.data;

            processIncomingPacket(
                pkt,
                recv.sender_addr,
                recv.sender_port,
                wg_dev,
                swim,
                udp_sock,
                stdout,
                &decrypt_storage,
                &decrypt_lens,
                &n_decrypted,
                service_filter,
                now_ns,
            );
        }
        for (0..n_decrypted) |i| {
            tun_dev.write(decrypt_storage[i][0..decrypt_lens[i]]) catch {};
        }

        // ─── 2. SWIM timers-only tick (gossip, failure detection, NAT) ───
        // Does NOT poll or read the socket — uses feedPacket above instead
        swim.tickTimersOnly();

        // ─── 3. Read Wintun → encrypt → send via UDP ───
        // Drain outbound TUN packets (up to 64 per iteration), routing both IPv4 and IPv6 (P0-3).
        var tun_count: u32 = 0;
        while (tun_count < 64) : (tun_count += 1) {
            const tun_n = tun_dev.read(&tun_buf) catch break;
            if (tun_n == 0) break;

            const ip_pkt = tun_buf[0..tun_n];
            var target_slot: ?usize = null;
            var identity_key: [32]u8 = undefined;
            var enc_len_opt: ?usize = null;
            {
                wg_dev.lock.lockSharedUncancelable(zio());
                defer wg_dev.lock.unlockShared(zio());
                if (wg_dev.lookupByIpPacketLocked(ip_pkt)) |slot| {
                    target_slot = slot;
                    if (wg_dev.peers[slot]) |*peer| {
                        identity_key = peer.identity_key;
                        enc_len_opt = wg_dev.encryptForPeerLocked(slot, ip_pkt, &encrypt_buf, now_ns) catch null;
                    }
                }
            }

            if (target_slot) |slot| {
                if (enc_len_opt) |enc_len| {
                    _ = sendWgCiphertextToPeer(swim, wg_dev, udp_sock, identity_key, encrypt_buf[0..enc_len], null);
                } else {
                    // No tunnel (or expired) — attempt handshake if due
                    if (wg_dev.initiateHandshakeAt(slot, now_ns)) |init_msg| {
                        const init_bytes = std.mem.asBytes(&init_msg);
                        _ = sendWgCiphertextToPeer(swim, wg_dev, udp_sock, identity_key, init_bytes, null);
                    } else |_| {} // rate-limited or other error
                }
            }
        }

        // ─── 4. Periodic 120s rekey / 180s stale-tunnel expiry (1s) & missing tunnels (10s) ───
        if (now_ns - last_rekey_tick_ns >= WG_MAINTENANCE_INTERVAL_NS) {
            last_rekey_tick_ns = now_ns;
            _ = tickWgRekeyAndExpiry(swim, wg_dev, udp_sock, now_ns);
        }
        if (now_ns - last_handshake_check_ns >= 10 * std.time.ns_per_s) {
            last_handshake_check_ns = now_ns;
            initiateMissingTunnels(swim, wg_dev, udp_sock, now_ns);
        }

        // ─── 5. Poll control socket for status queries ───
        _ = control_socket.poll();
        control_socket.tickTransfers();

        // ─── 6. Short sleep to avoid CPU spin (10ms) ───
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(10 * std.time.ns_per_ms), .awake) catch {};
    }
}

/// Readiness flags returned by `waitForGossipOrControl` so callers only invoke
/// `control_socket.pollNow()` when a control client is actually waiting (R-2 / DP-1).
const WaitReady = struct {
    udp: bool = false,
    control: bool = false,
    extra: bool = false,
};

/// Wait until gossip datagrams, a control connection, or an extra fd (TUN) is
/// ready. A control command no longer waits out the full gossip poll interval,
/// and active transfers keep a short tick for pacing and retransmission.
fn waitForGossipOrControl(swim: *lib.discovery.Swim.SwimProtocol, control_socket: *lib.services.Control.ControlSocket, extra_fd: posix.fd_t) WaitReady {
    const idle_ms: i32 = @min(@as(i32, @intCast(swim.config.gossip_interval_ms)), 200);
    const timeout: i32 = if (control_socket.transfersActive()) 5 else idle_ms;
    var fds = [_]posix.pollfd{
        .{ .fd = swim.socket.fd, .events = posix.POLL.IN, .revents = 0 },
        .{ .fd = control_socket.getPollFd(), .events = posix.POLL.IN, .revents = 0 },
        .{ .fd = extra_fd, .events = posix.POLL.IN, .revents = 0 },
    };
    _ = posix.poll(&fds, timeout) catch return .{};
    return .{
        .udp = fds[0].revents != 0,
        .control = fds[1].revents != 0,
        .extra = fds[2].revents != 0,
    };
}

fn gossipOnlyEventLoop(
    swim: *lib.discovery.Swim.SwimProtocol,
    control_socket: *lib.services.Control.ControlSocket,
) !void {
    var last_xfer_tick_ns: i128 = 0;
    while (swim.running.load(.acquire)) {
        if (comptime @import("builtin").target.os.tag == .windows) {
            try swim.tick();
            _ = control_socket.poll();
            control_socket.tickTransfers();
        } else {
            const ready = waitForGossipOrControl(swim, control_socket, -1);
            try swim.tickWithTimeout(0);
            if (ready.control) {
                _ = control_socket.pollNow();
            }
            const now_ns = nowAwakeNs();
            if (control_socket.transfersActive() or ready.control or (now_ns - last_xfer_tick_ns >= 200 * std.time.ns_per_ms)) {
                control_socket.tickTransfers();
                last_xfer_tick_ns = now_ns;
            }
        }
    }
}

/// Linux `--kernel` WireGuard event loop: multiplexes SWIM gossip UDP,
/// control socket (`STATUS`, `PEERS`, `RELOAD`, `STOP`, messaging, transfers),
/// and `SIGHUP` trust reloads so operational IPC works identically to userspace
/// and gossip-only modes (P0-14).
fn kernelEventLoop(
    swim: *lib.discovery.Swim.SwimProtocol,
    control_socket: *lib.services.Control.ControlSocket,
) !void {
    var last_xfer_tick_ns: i128 = 0;
    while (swim.running.load(.acquire)) {
        if (comptime @import("builtin").target.os.tag == .windows) {
            try swim.tick();
            _ = control_socket.poll();
            control_socket.tickTransfers();
        } else {
            const ready = waitForGossipOrControl(swim, control_socket, -1);
            if (ready.control) {
                _ = control_socket.pollNow();
                if (!swim.running.load(.acquire)) break;
            }
            try swim.tickWithTimeout(0);
            const now_ns = nowAwakeNs();
            if (control_socket.transfersActive() or ready.control or (now_ns - last_xfer_tick_ns >= 200 * std.time.ns_per_ms)) {
                control_socket.tickTransfers();
                last_xfer_tick_ns = now_ns;
            }
        }
    }
}

/// macOS / FreeBSD userspace event loop — simplified single-threaded poll loop.
///
/// SECURITY/RELIABILITY (P0-1): Drains `udp_sock` and demultiplexes WireGuard +
/// SWIM packets via `processIncomingPacket` BEFORE calling `swim.tickTimersOnly()`
/// (never `swim.tickWithTimeout(0)`, which shares `udp_sock` and would silently
/// discard all WireGuard handshakes and transport packets).
fn macosEventLoop(
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    udp_sock: *lib.net.Udp.UdpSocket,
    tun_dev: *lib.net.Tun.TunDevice,
    stdout: std.Io.File,
    service_filter: *const lib.services.Policy.ServiceFilter,
    control_socket: *lib.services.Control.ControlSocket,
) !void {
    var tun_buf: [65536]u8 = undefined;
    var udp_recv_buf: [lib.nat.Relay.MAX_RELAY_DATAGRAM]u8 = undefined;
    var decrypt_storage: [64][1500]u8 = undefined;
    var decrypt_lens: [64]usize = undefined;
    var encrypt_buf: [2048]u8 = undefined; // 16B header + 1500B payload + 16B poly1305 tag
    var last_handshake_check_ns: i128 = 0;
    var last_timer_tick_ns: i128 = 0;
    var last_rekey_tick_ns: i128 = nowAwakeNs();

    while (swim.running.load(.acquire)) {
        const ready = waitForGossipOrControl(swim, control_socket, tun_dev.fd);
        const now_ns = nowAwakeNs();

        // ─── 1. Drain incoming UDP packets FIRST (WG + SWIM multiplexed, P0-1) ───
        var udp_count: u32 = 0;
        var n_decrypted: usize = 0;
        while (udp_count < 64) : (udp_count += 1) {
            const recv = (udp_sock.recvFrom(&udp_recv_buf) catch break) orelse break;
            const pkt = recv.data;

            processIncomingPacket(
                pkt,
                recv.sender_addr,
                recv.sender_port,
                wg_dev,
                swim,
                udp_sock,
                stdout,
                &decrypt_storage,
                &decrypt_lens,
                &n_decrypted,
                service_filter,
                now_ns,
            );
        }
        for (0..n_decrypted) |i| {
            tun_dev.write(decrypt_storage[i][0..decrypt_lens[i]]) catch {};
        }

        // ─── 2. SWIM timers-only tick (does NOT drain udp_sock) ───
        const timer_due = (now_ns - last_timer_tick_ns >= 50 * std.time.ns_per_ms);
        if (timer_due or (!ready.udp and !ready.extra and !ready.control)) {
            swim.tickTimersOnly();
            last_timer_tick_ns = now_ns;
        }

        // ─── 3. Read utun/tun → encrypt → send via UDP (IPv4 + IPv6, P0-3) ───
        var tun_count: u32 = 0;
        while (tun_count < 64) : (tun_count += 1) {
            const tun_n = tun_dev.read(&tun_buf) catch break;
            if (tun_n == 0) break;

            const ip_pkt = tun_buf[0..tun_n];
            var target_slot: ?usize = null;
            var identity_key: [32]u8 = undefined;
            var enc_len_opt: ?usize = null;
            {
                wg_dev.lock.lockSharedUncancelable(zio());
                defer wg_dev.lock.unlockShared(zio());
                if (wg_dev.lookupByIpPacketLocked(ip_pkt)) |slot| {
                    target_slot = slot;
                    if (wg_dev.peers[slot]) |*peer| {
                        identity_key = peer.identity_key;
                        enc_len_opt = wg_dev.encryptForPeerLocked(slot, ip_pkt, &encrypt_buf, now_ns) catch null;
                    }
                }
            }

            if (target_slot) |slot| {
                if (enc_len_opt) |enc_len| {
                    _ = sendWgCiphertextToPeer(swim, wg_dev, udp_sock, identity_key, encrypt_buf[0..enc_len], null);
                } else {
                    // No tunnel (or expired) — attempt handshake if due
                    if (wg_dev.initiateHandshakeAt(slot, now_ns)) |init_msg| {
                        const init_bytes = std.mem.asBytes(&init_msg);
                        _ = sendWgCiphertextToPeer(swim, wg_dev, udp_sock, identity_key, init_bytes, null);
                    } else |_| {}
                }
            }
        }

        // ─── 4. Periodic 120s rekey / 180s stale-tunnel expiry (1s) & missing tunnels (10s) ───
        if (now_ns - last_rekey_tick_ns >= WG_MAINTENANCE_INTERVAL_NS) {
            last_rekey_tick_ns = now_ns;
            _ = tickWgRekeyAndExpiry(swim, wg_dev, udp_sock, now_ns);
        }
        if (now_ns - last_handshake_check_ns >= 10 * std.time.ns_per_s) {
            last_handshake_check_ns = now_ns;
            initiateMissingTunnels(swim, wg_dev, udp_sock, now_ns);
        }

        // ─── 5. Poll control socket immediately when ready (R-2) & tick transfers ───
        if (ready.control) {
            _ = control_socket.pollNow();
        }
        if (control_socket.transfersActive() or timer_due or ready.control) {
            control_socket.tickTransfers();
        }
    }
}

/// Linux userspace event loop — multi-threaded with BatchUdp and io_uring.
///
/// Architecture (pipeline mode, encrypt_workers > 0):
/// - N data-plane workers: each reads from TUN (multi-queue fd), pushes
///   {packet, peer} into a lockfree ring.
/// - M encrypt workers: pop from queue, encrypt via UDP GSO (single sendmsg per peer).
/// - Control-plane (this function): receives all UDP (GRO coalesced or batch),
///   dispatches handshakes, SWIM gossip, and decrypts transport → TUN.
///
/// Architecture (legacy mode, encrypt_workers == 0):
/// - N data-plane workers: each reads TUN, encrypts, sends UDP (serial).
fn userspaceEventLoop(
    swim: *lib.discovery.Swim.SwimProtocol,
    wg_dev: *lib.wireguard.Device.WgDevice,
    udp_sock: *lib.net.Udp.UdpSocket,
    tun_dev: lib.net.Tun.TunDevice,
    stdout: std.Io.File,
    encrypt_workers_arg: ?usize,
    service_filter: *const lib.services.Policy.ServiceFilter,
    control_socket: *lib.services.Control.ControlSocket,
) !void {
    const BatchUdp = lib.net.BatchUdp;

    // Determine TUN reader count: min(cpus, MAX_WORKERS), at least 1
    const cpu_count = std.Thread.getCpuCount() catch 1;
    const n_tun_readers = @min(cpu_count, MAX_WORKERS);

    // Determine encrypt worker count (auto-selects parallel pipeline on multi-core hosts)
    const n_encrypt = resolveEncryptWorkers(encrypt_workers_arg, cpu_count);
    const mode_label = if (encrypt_workers_arg == null) "auto" else "explicit";

    if (n_encrypt > 0) {
        writeFormatted(stdout, "  pipeline: {d} TUN readers + {d} encrypt workers ({s}, on {d} CPUs)\n", .{ n_tun_readers, n_encrypt, mode_label, cpu_count }) catch {};
    } else {
        writeFormatted(stdout, "  data-plane workers: {d} ({s} serial mode, on {d} CPUs)\n", .{ n_tun_readers, mode_label, cpu_count }) catch {};
    }

    // Open additional TUN queue fds for workers
    var tun_fds: [MAX_WORKERS]posix.fd_t = undefined;
    var opened_workers: usize = 0;

    for (0..n_tun_readers) |w| {
        if (w == 0) {
            tun_fds[0] = tun_dev.fd;
        } else {
            const extra_tun = tun_dev.openQueue() catch {
                writeFormatted(stdout, "  warning: could not open TUN queue {d}\n", .{w}) catch {};
                break;
            };
            tun_fds[w] = extra_tun.fd;
        }
        opened_workers += 1;
    }

    writeFormatted(stdout, "  opened {d} TUN queues\n", .{opened_workers}) catch {};

    // Set all TUN fds to non-blocking (only for legacy poll+read path).
    // io_uring manages its own waiting and needs blocking fds.
    const use_tun_io_uring = lib.net.IoUring.isTunReaderAvailable();
    if (!use_tun_io_uring) {
        for (0..opened_workers) |w| {
            const flags = posix.system.fcntl(tun_fds[w], posix.F.GETFL, @as(usize, 0));
            switch (posix.errno(flags)) {
                .SUCCESS => {},
                else => continue,
            }

            const rc = posix.system.fcntl(
                tun_fds[w],
                posix.F.SETFL,
                @as(usize, @intCast(flags)) | @as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")),
            );
            switch (posix.errno(rc)) {
                .SUCCESS => {},
                else => {},
            }
        }
    }

    // Total thread pool
    const MAX_TOTAL_THREADS = MAX_WORKERS + MAX_ENCRYPT_WORKERS + MAX_RX_WORKERS;
    var threads: [MAX_TOTAL_THREADS]std.Thread = undefined;
    var spawned: usize = 0;

    // Zero-copy pipeline state (heap allocated — DataPlanePool is ~33MB)
    const Pipeline = lib.net.Pipeline;
    const page_alloc = std.heap.page_allocator;
    var data_pool_opt: ?*Pipeline.DataPlanePool = null;
    var crypto_queue_opt: ?*Pipeline.CryptoQueue = null;
    var owned_gso_fd: ?posix.fd_t = null;

    if (n_encrypt > 0) {
        const data_pool = page_alloc.create(Pipeline.DataPlanePool) catch {
            writeFormatted(stdout, "  error: failed to allocate data plane pool\n", .{}) catch {};
            return error.OutOfMemory;
        };
        // Initialize scalar/lock fields in-place rather than `data_pool.* = .{}` so
        // Zig does not materialize a ~35 MiB constant in `.rodata` or fault in all
        // 16,384 packet buffer pages at startup (keeps binary ~2 MiB and RSS crisp).
        data_pool.buf_lock = .init;
        data_pool.free_buf_count = Pipeline.MAX_BUFFERS;
        data_pool.batch_lock = .init;
        data_pool.free_batch_count = Pipeline.MAX_BATCHES;
        data_pool.init();
        data_pool_opt = data_pool;
        errdefer page_alloc.destroy(data_pool);

        const crypto_queue = page_alloc.create(Pipeline.CryptoQueue) catch {
            writeFormatted(stdout, "  error: failed to allocate crypto queue\n", .{}) catch {};
            return error.OutOfMemory;
        };
        crypto_queue.* = Pipeline.CryptoQueue{};
        crypto_queue_opt = crypto_queue;
        errdefer page_alloc.destroy(crypto_queue);

        // Create dedicated GSO socket for data-plane sends (send-only, no bind).
        // This socket has IP_PMTUDISC_PROBE (required for >MTU GSO sendmsg)
        // so it's separate from the control-plane socket used for handshakes/SWIM.
        const Udp = lib.net.Udp;
        const gso_fd = blk: {
            const sock = Udp.UdpSocket.createGSOSender() catch {
                writeFormatted(stdout, "  warning: GSO socket failed, data-plane uses shared socket\n", .{}) catch {};
                break :blk udp_sock.fd;
            };
            owned_gso_fd = sock.fd;
            writeFormatted(stdout, "  GSO send socket: fd={d} (IP_PMTUDISC_PROBE, SO_SNDBUF=4M)\n", .{sock.fd}) catch {};
            break :blk sock.fd;
        };

        // Log io_uring TUN reader choice (detection happened above)
        if (use_tun_io_uring) {
            writeFormatted(stdout, "  io_uring TUN: using ring-based TUN reader\n", .{}) catch {};
        } else {
            writeFormatted(stdout, "  io_uring TUN: {s}, using poll+read TUN reader\n", .{lib.net.IoUring.tunReaderUnavailableReason()}) catch {};
        }

        // Parallel pipeline: TUN readers + encrypt workers
        for (0..opened_workers) |w| {
            const args = .{
                &swim.running,
                wg_dev,
                tun_fds[w],
                gso_fd,
                tun_dev.vnet_hdr,
                data_pool,
                crypto_queue,
            };
            const thread = if (use_tun_io_uring)
                std.Thread.spawn(.{}, tunReaderIoUring, args)
            else
                std.Thread.spawn(.{}, tunReaderPipeline, args);

            threads[spawned] = thread catch {
                writeFormatted(stdout, "  warning: failed to spawn TUN reader {d}\n", .{w}) catch {};
                continue;
            };
            spawned += 1;
        }

        for (0..n_encrypt) |e| {
            threads[spawned] = std.Thread.spawn(.{}, cryptoWorkerPipeline, .{
                &swim.running,
                wg_dev,
                gso_fd,
                data_pool,
                crypto_queue,
            }) catch {
                writeFormatted(stdout, "  warning: failed to spawn encrypt worker {d}\n", .{e}) catch {};
                continue;
            };
            spawned += 1;
        }
    } else {
        // Legacy serial mode: each worker does TUN read + encrypt + send
        for (0..opened_workers) |w| {
            threads[spawned] = std.Thread.spawn(.{}, dataPlaneWorker, .{
                &swim.running,
                swim,
                wg_dev,
                tun_fds[w],
                udp_sock.fd,
                tun_dev.vnet_hdr,
            }) catch {
                writeFormatted(stdout, "  warning: failed to spawn worker {d}\n", .{w}) catch {};
                continue;
            };
            spawned += 1;
        }
    }
    writeFormatted(stdout, "  spawned {d} data-plane threads\n", .{spawned}) catch {};

    // ── Control-plane loop: SWIM + handshakes + decrypt on original gossip socket ──
    // Enable UDP GRO: kernel coalesces consecutive UDP segments into one 64KB buffer,
    // reducing recvmsg syscalls by ~40x compared to recvmmsg with individual buffers.
    udp_sock.enableGRO();

    // Enable busy-polling: kernel spins for 50μs inside poll() before sleeping,
    // reducing wake-up latency for high-throughput bursts.
    const SO_BUSY_POLL = 46;
    const busy_poll_us: u32 = 50; // microseconds
    posix.setsockopt(udp_sock.fd, posix.SOL.SOCKET, SO_BUSY_POLL, std.mem.asBytes(&busy_poll_us)) catch {};

    var gro_rx = BatchUdp.GROReceiver{};
    var udp_ring: lib.net.IoUring.UdpRing = undefined;
    var udp_ring_init_error: ?anyerror = null;
    const udp_ring_available = lib.net.IoUring.isUdpRingAvailable();
    const use_udp_ring = blk: {
        if (!udp_ring_available) break :blk false;
        udp_ring.init(udp_sock.fd) catch |err| {
            udp_ring_init_error = err;
            break :blk false;
        };
        break :blk true;
    };
    defer if (use_udp_ring) udp_ring.deinit();
    const udp_path = lib.net.IoUring.selectUdpPath(udp_ring_available, use_udp_ring);
    switch (udp_path) {
        .io_uring => {
            const buffer_msg = if (udp_ring.registered_buffers) "registered buffers" else "unregistered buffers";
            writeFormatted(stdout, "  UDP path: io_uring recvmsg/sendmsg ring active ({s})\n", .{buffer_msg}) catch {};
        },
        .poll_recvmsg => |reason| switch (reason) {
            .runtime_unavailable => writeFormatted(stdout, "  UDP path: poll+recvmsg (io_uring runtime unavailable)\n", .{}) catch {},
            .init_failed => {
                if (udp_ring_init_error) |err| {
                    writeFormatted(stdout, "  UDP path: poll+recvmsg (io_uring init failed: {s})\n", .{@errorName(err)}) catch {};
                } else {
                    writeFormatted(stdout, "  UDP path: poll+recvmsg (io_uring init failed)\n", .{}) catch {};
                }
            },
        },
    }

    const MAX_DECRYPTED = RX_DECRYPT_BATCH;
    const COALESCE_FLUSH_THRESHOLD = MAX_DECRYPTED - 48; // 80: lets TCP coalescing reach full 64 KiB (~46 segs)
    const TIMER_TICK_INTERVAL_NS: i128 = 50 * std.time.ns_per_ms;
    var decrypt_storage: [MAX_DECRYPTED][1500]u8 = undefined;
    var decrypt_lens: [MAX_DECRYPTED]usize = undefined;
    // Room for every recv and send slot plus the wait's own timeout and wake-up.
    var cqe_buffer: [lib.net.IoUring.UdpRing.RECV_DEPTH + lib.net.IoUring.UdpRing.SEND_DEPTH + 4]std.os.linux.io_uring_cqe = undefined;
    var last_timer_tick_ns: i128 = nowAwakeNs();
    var last_rekey_tick_ns: i128 = last_timer_tick_ns;

    while (swim.running.load(.acquire)) {
        const transfers_active = control_socket.transfersActive();
        var control_ready = false;
        var wait_timed_out = false;

        if (use_udp_ring) {
            const UdpRing = lib.net.IoUring.UdpRing;
            // Sleeps in the kernel on a single POLL_ADD + timeout + control wake fd
            // (O_NONBLOCK preserved, zero iou-wrk threads, batched MSG_DONTWAIT drain).
            const wait_ns: u64 = if (transfers_active) 5 * std.time.ns_per_ms else 50 * std.time.ns_per_ms;
            var n_cqes = udp_ring.waitCompletions(&cqe_buffer, wait_ns, control_socket.getPollFd()) catch 0;
            const batch_now_ns = nowAwakeNs();
            var n_decrypted: usize = 0;
            var drain_batches: usize = 0;

            while (n_cqes > 0) {
                for (cqe_buffer[0..n_cqes]) |cqe| {
                    if (UdpRing.isWakeCompletion(cqe)) control_ready = true;
                    if (UdpRing.isTimeoutExpired(cqe)) wait_timed_out = true;
                    if (udp_ring.noteWaitCompletion(cqe)) continue;
                    udp_ring.noteSendCompletion(cqe);
                    const recv = udp_ring.recvCompletion(cqe) orelse continue;

                    processGroDatagram(
                        recv.data,
                        recv.segment_size,
                        recv.sender_addr,
                        recv.sender_port,
                        wg_dev,
                        swim,
                        udp_sock,
                        &tun_dev,
                        stdout,
                        &decrypt_storage,
                        &decrypt_lens,
                        &n_decrypted,
                        service_filter,
                        batch_now_ns,
                    );

                    // Flush decrypted packets to TUN once the widened coalescing window fills
                    if (n_decrypted >= COALESCE_FLUSH_THRESHOLD) {
                        flushDecryptedToTun(&tun_dev, &decrypt_storage, &decrypt_lens, &n_decrypted);
                    }
                }

                drain_batches += 1;
                if (!udp_ring.hasMoreRecv() or drain_batches >= 16) break;
                n_cqes = udp_ring.drainRecv(&cqe_buffer) catch break;
            }

            // Final flush of remaining decrypted packets
            flushDecryptedToTun(&tun_dev, &decrypt_storage, &decrypt_lens, &n_decrypted);
        } else {
            var fds = [_]posix.pollfd{
                .{ .fd = udp_sock.fd, .events = posix.POLL.IN, .revents = 0 },
                .{ .fd = control_socket.getPollFd(), .events = posix.POLL.IN, .revents = 0 },
            };
            const poll_rc = posix.poll(&fds, if (transfers_active) 5 else 50) catch continue;
            wait_timed_out = (poll_rc == 0);
            control_ready = (fds[1].revents != 0);

            if (fds[0].revents & posix.POLL.IN != 0) {
                const batch_now_ns = nowAwakeNs();
                var n_decrypted: usize = 0;
                var gro_count: usize = 0;

                // Drain loop: process pending GRO batches (bounded to prevent timer starvation)
                while (gro_count < 64) : (gro_count += 1) {
                    const total_bytes = gro_rx.recvGRO(udp_sock.fd);
                    if (total_bytes == 0) break; // EAGAIN — socket drained

                    const sender = gro_rx.getSender();
                    processGroDatagram(
                        gro_rx.buf[0..total_bytes],
                        gro_rx.segment_size,
                        sender.addr,
                        sender.port,
                        wg_dev,
                        swim,
                        udp_sock,
                        &tun_dev,
                        stdout,
                        &decrypt_storage,
                        &decrypt_lens,
                        &n_decrypted,
                        service_filter,
                        batch_now_ns,
                    );

                    // Flush decrypted packets to TUN once the widened coalescing window fills
                    if (n_decrypted >= COALESCE_FLUSH_THRESHOLD) {
                        flushDecryptedToTun(&tun_dev, &decrypt_storage, &decrypt_lens, &n_decrypted);
                    }
                }

                // Final flush of remaining decrypted packets
                flushDecryptedToTun(&tun_dev, &decrypt_storage, &decrypt_lens, &n_decrypted);
            }
        }

        // Throttle SWIM timer ticks to 50 ms (or idle wait timeout) instead of running every batch.
        const now_ns = nowAwakeNs();
        const timer_due = wait_timed_out or (now_ns - last_timer_tick_ns >= TIMER_TICK_INTERVAL_NS);
        if (timer_due) {
            swim.tickTimersOnly();
            last_timer_tick_ns = now_ns;
            if (now_ns - last_rekey_tick_ns >= WG_MAINTENANCE_INTERVAL_NS) {
                _ = tickWgRekeyAndExpiry(swim, wg_dev, udp_sock, now_ns);
                last_rekey_tick_ns = now_ns;
            }
        }

        // Only accept() on the control socket when its descriptor actually became readable.
        // Call pollNow() to bypass empty-poll throttling since readiness was already confirmed (R-2).
        if (control_ready) {
            _ = control_socket.pollNow();
        }
        if (transfers_active or timer_due or control_ready) {
            control_socket.tickTransfers();
        }
    }

    // Send leave announcement safely from the main thread
    swim.broadcastLeave();

    // Signal encrypt workers to stop, then wait for all threads
    if (crypto_queue_opt) |cq| {
        cq.close();
    }
    for (0..spawned) |w| {
        threads[w].join();
    }

    // Cleanly release pipeline heap allocations and dedicated GSO socket after workers exit
    if (owned_gso_fd) |fd| _ = std.c.close(fd);
    if (crypto_queue_opt) |cq| page_alloc.destroy(cq);
    if (data_pool_opt) |dp| page_alloc.destroy(dp);

    // Close extra TUN fds (skip tun_fds[0] — primary, closed by caller)
    for (1..opened_workers) |w| {
        _ = std.c.close(tun_fds[w]);
    }
}

/// Look up which WgDevice peer slot corresponds to a mesh IP address.
fn findPeerByMeshIp(
    wg_dev: *const lib.wireguard.Device.WgDevice,
    swim: *const lib.discovery.Swim.SwimProtocol,
    mesh_ip: [4]u8,
) ?usize {
    // Walk membership table to find identity_key for this mesh IP,
    // then map to WgDevice slot. SECURITY (H7): read lock vs SWIM-thread rehash.
    swim.membership.lock.lockSharedUncancelable(zio());
    defer swim.membership.lock.unlockShared(zio());
    var iter = swim.membership.peers.iterator();
    while (iter.next()) |entry| {
        const peer = entry.value_ptr;
        if (std.mem.eql(u8, &peer.mesh_ip, &mesh_ip)) {
            return wg_dev.findByIdentity(entry.key_ptr.*);
        }
    }
    return null;
}

/// Parse a dotted-decimal IPv4 address like "1.2.3.4" into [4]u8.
fn parseIpv4(s: []const u8) ?[4]u8 {
    var result: [4]u8 = undefined;
    var octet: u16 = 0;
    var dots: u8 = 0;

    for (s) |c| {
        if (c == '.') {
            if (octet > 255) return null;
            result[dots] = @intCast(octet);
            dots += 1;
            if (dots > 3) return null;
            octet = 0;
        } else if (c >= '0' and c <= '9') {
            octet = octet * 10 + (c - '0');
        } else {
            return null;
        }
    }

    if (dots != 3 or octet > 255) return null;
    result[3] = @intCast(octet);
    return result;
}

fn parseIpv6Endpoint(s: []const u8, port: u16) ?@import("protocol/messages.zig").Endpoint {
    var ep_buf: [96]u8 = undefined;
    const ep_str = if (s.len > 0 and s[0] == '[')
        std.fmt.bufPrint(&ep_buf, "{s}:{d}", .{ s, port }) catch return null
    else
        std.fmt.bufPrint(&ep_buf, "[{s}]:{d}", .{ s, port }) catch return null;
    return lib.discovery.Seed.parseEndpoint(ep_str);
}

fn cmdDown(allocator: std.mem.Allocator) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    var response_buf: [1024]u8 = undefined;
    if (lib.services.Control.request(allocator, "STOP", &response_buf)) |n| {
        if (std.mem.indexOf(u8, response_buf[0..n], "\"ok\":true") != null) {
            try stdout.writeStreamingAll(zio(), "meshguard stop requested via control socket.\n");
            return;
        }
        try writeFormatted(stderr, "error: daemon rejected stop request: {s}", .{response_buf[0..n]});
        std.process.exit(1);
    } else |err| switch (err) {
        error.ControlSocketUnavailable => {
            if (comptime @import("builtin").target.os.tag != .linux) {
                try stderr.writeStreamingAll(zio(), "meshguard is not running (control socket unavailable).\n");
                std.process.exit(1);
            }
        },
        else => {
            try writeFormatted(stderr, "error: control socket stop failed: {s}\n", .{@errorName(err)});
            std.process.exit(1);
        },
    }

    lib.wireguard.Config.teardown(lib.wireguard.Config.DEFAULT_IFNAME) catch |err| {
        switch (err) {
            error.SocketCreateFailed => try stderr.writeStreamingAll(zio(), "error: permission denied. Run with sudo.\n"),
            error.NetlinkError => try stderr.writeStreamingAll(zio(), "error: interface mg0 not found.\n"),
            else => try writeFormatted(stderr, "error: {s}\n", .{@errorName(err)}),
        }
        std.process.exit(1);
    };

    try stdout.writeStreamingAll(zio(), "meshguard stopped. Interface mg0 removed.\n");
}

fn cmdStatus(allocator: std.mem.Allocator) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    var response_buf: [4096]u8 = undefined;
    if (lib.services.Control.request(allocator, "STATUS", &response_buf)) |n| {
        try printControlStatus(allocator, stdout, response_buf[0..n]);
        return;
    } else |err| switch (err) {
        error.ControlSocketUnavailable => {
            if (comptime @import("builtin").target.os.tag != .linux) {
                try stderr.writeStreamingAll(zio(), "meshguard is not running (control socket unavailable).\n");
                std.process.exit(1);
            }
        },
        else => {
            try writeFormatted(stderr, "error: control socket status failed: {s}\n", .{@errorName(err)});
            std.process.exit(1);
        },
    }

    const Netlink = lib.wireguard.Netlink;

    // Check if interface exists
    const ifindex = lib.wireguard.RtNetlink.getInterfaceIndex("mg0") catch {
        try stderr.writeStreamingAll(zio(), "meshguard is not running (no mg0 interface).\n");
        std.process.exit(1);
    };

    // Resolve WireGuard generic netlink family
    const family_id = Netlink.resolveWireguardFamily() catch {
        try writeFormatted(stdout, "meshguard is running.\n  interface: mg0 (index {d})\n  (could not query WireGuard device — kernel module not loaded?)\n", .{ifindex});
        return;
    };

    // Query device info
    const dev = Netlink.getDevice(family_id, "mg0") catch {
        // Fallback for userspace WG mode — kernel doesn't know about the device
        try writeFormatted(stdout, "meshguard is running.\n  interface: mg0 (index {d})\n  mode: userspace\n", .{ifindex});

        // Show config info
        const config_dir = lib.config.Config.ensureConfigDir(allocator) catch null;
        if (config_dir) |dir| {
            defer allocator.free(dir);

            // Identity
            const kp = Identity.load(allocator, dir) catch null;
            if (kp) |k| {
                const pk = k.public_key.toBytes();
                try writeFormatted(stdout, "  public key: {x:0>2}{x:0>2}{x:0>2}{x:0>2}...{x:0>2}{x:0>2}\n", .{
                    pk[0], pk[1], pk[2], pk[3], pk[30], pk[31],
                });
                const mesh_ip = lib.wireguard.Ip.deriveFromPubkey(k.public_key);
                try writeFormatted(stdout, "  mesh IP: {d}.{d}.{d}.{d}\n", .{ mesh_ip[0], mesh_ip[1], mesh_ip[2], mesh_ip[3] });
            }

            // Authorized peers
            const peers = lib.identity.Trust.loadAuthorizedKeys(allocator, dir) catch null;
            if (peers) |p| {
                defer {
                    for (p) |peer| allocator.free(peer.name);
                    allocator.free(p);
                }
                try writeFormatted(stdout, "  peers trusted: {d}\n", .{p.len});
            }

            // Seeds from file
            const seeds_path = std.fs.path.join(allocator, &.{ dir, "seeds" }) catch null;
            if (seeds_path) |sp| {
                defer allocator.free(sp);
                const sf = std.Io.Dir.openFileAbsolute(zio(), sp, .{}) catch null;
                if (sf) |f| {
                    defer f.close(zio());
                    var sbuf: [512]u8 = undefined;
                    const sread = readAll(f, &sbuf) catch 0;
                    if (sread > 0) {
                        const seeds_data = std.mem.trimEnd(u8, sbuf[0..sread], "\n\r \t");
                        // Count lines
                        var seed_count: u32 = 0;
                        var rest: []const u8 = seeds_data;
                        while (rest.len > 0) {
                            const nl = std.mem.indexOfScalar(u8, rest, '\n');
                            const line = if (nl) |n| rest[0..n] else rest;
                            rest = if (nl) |n| rest[n + 1 ..] else rest[rest.len..];
                            if (std.mem.trimEnd(u8, line, "\r \t").len > 0) seed_count += 1;
                        }
                        try writeFormatted(stdout, "  seeds: {d}\n", .{seed_count});
                    }
                }
            }
        }

        // Systemd uptime and memory
        {
            var child = spawnChild(.{
                .argv = &.{
                    "systemctl",                                     "show",       "meshguard",
                    "--property=ActiveEnterTimestamp,MemoryCurrent", "--no-pager",
                },
                .stdout = .pipe,
                .stderr = .ignore,
            }) catch return;
            defer child.kill(zio());

            var out_buf: [512]u8 = undefined;
            const out_read = readAll(child.stdout.?, &out_buf) catch 0;
            _ = child.wait(zio()) catch {};

            if (out_read > 0) {
                const output = out_buf[0..out_read];

                // Parse ActiveEnterTimestamp
                if (std.mem.indexOf(u8, output, "ActiveEnterTimestamp=")) |pos| {
                    const line_start = pos + "ActiveEnterTimestamp=".len;
                    const line_end = std.mem.indexOfScalarPos(u8, output, line_start, '\n') orelse output.len;
                    const ts_str = std.mem.trimEnd(u8, output[line_start..line_end], "\r \t");
                    if (ts_str.len > 0) {
                        try writeFormatted(stdout, "  started: {s}\n", .{ts_str});
                    }
                }

                // Parse MemoryCurrent
                if (std.mem.indexOf(u8, output, "MemoryCurrent=")) |pos| {
                    const line_start = pos + "MemoryCurrent=".len;
                    const line_end = std.mem.indexOfScalarPos(u8, output, line_start, '\n') orelse output.len;
                    const mem_str = std.mem.trimEnd(u8, output[line_start..line_end], "\r \t");
                    const mem_bytes = std.fmt.parseInt(u64, mem_str, 10) catch 0;
                    if (mem_bytes > 0) {
                        const mb_whole = mem_bytes / (1024 * 1024);
                        const mb_frac = (mem_bytes * 10 / (1024 * 1024)) % 10;
                        try writeFormatted(stdout, "  memory: {d}.{d}M\n", .{ mb_whole, mb_frac });
                    }
                }
            }
        }
        return;
    };

    // Format public key as hex prefix
    try writeFormatted(stdout, "meshguard is running.\n", .{});
    try writeFormatted(stdout, "  interface: mg0 (index {d})\n", .{ifindex});
    try writeFormatted(stdout, "  public key: {x:0>2}{x:0>2}{x:0>2}{x:0>2}...{x:0>2}{x:0>2}\n", .{
        dev.public_key[0],  dev.public_key[1],  dev.public_key[2], dev.public_key[3],
        dev.public_key[30], dev.public_key[31],
    });
    try writeFormatted(stdout, "  listening port: {d}\n", .{dev.listen_port});
    try writeFormatted(stdout, "  peers: {d}\n", .{dev.peer_count});

    if (dev.peer_count == 0) return;

    try stdout.writeStreamingAll(zio(), "\n");

    // Display each peer
    const now = nowUnixSecs();
    for (dev.peers[0..dev.peer_count]) |peer| {
        // Peer pubkey (hex prefix)
        try writeFormatted(stdout, "  peer: {x:0>2}{x:0>2}{x:0>2}{x:0>2}...\n", .{
            peer.public_key[0], peer.public_key[1], peer.public_key[2], peer.public_key[3],
        });

        // Mesh IP (from allowed IPs)
        if (peer.allowed_ip[0] != 0) {
            try writeFormatted(stdout, "    mesh ip: {d}.{d}.{d}.{d}/{d}\n", .{
                peer.allowed_ip[0], peer.allowed_ip[1], peer.allowed_ip[2], peer.allowed_ip[3],
                peer.allowed_cidr,
            });
        }
        if (peer.allowed_cidr6 != 0) {
            var peer_ip6_buf: [64]u8 = undefined;
            const peer_ip6_str = lib.wireguard.Ip.formatIpv6(peer.allowed_ip6, &peer_ip6_buf);
            try writeFormatted(stdout, "    mesh ipv6: {s}/{d}\n", .{ peer_ip6_str, peer.allowed_cidr6 });
        }

        // Endpoint
        if (peer.endpoint_addr[0] != 0 or peer.endpoint_port != 0) {
            try writeFormatted(stdout, "    endpoint: {d}.{d}.{d}.{d}:{d}\n", .{
                peer.endpoint_addr[0], peer.endpoint_addr[1],
                peer.endpoint_addr[2], peer.endpoint_addr[3],
                peer.endpoint_port,
            });
        }

        // Last handshake
        if (peer.last_handshake_sec > 0) {
            const ago = now - peer.last_handshake_sec;
            if (ago < 60) {
                try writeFormatted(stdout, "    last handshake: {d}s ago\n", .{ago});
            } else if (ago < 3600) {
                try writeFormatted(stdout, "    last handshake: {d}m {d}s ago\n", .{ @divFloor(ago, 60), @mod(ago, 60) });
            } else {
                try writeFormatted(stdout, "    last handshake: {d}h {d}m ago\n", .{ @divFloor(ago, 3600), @divFloor(@mod(ago, 3600), 60) });
            }
        } else {
            try stdout.writeStreamingAll(zio(), "    last handshake: never\n");
        }

        // Transfer stats
        const rx = formatBytes(peer.rx_bytes);
        const tx = formatBytes(peer.tx_bytes);
        try writeFormatted(stdout, "    transfer: ↓ {d}.{d:0>1} {s}  ↑ {d}.{d:0>1} {s}\n", .{
            rx.whole, rx.frac, rx.unit, tx.whole, tx.frac, tx.unit,
        });
    }
}

fn jsonStringField(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .string => |s| s,
        else => null,
    };
}

fn jsonIntField(obj: std.json.ObjectMap, key: []const u8) ?i64 {
    const value = obj.get(key) orelse return null;
    return switch (value) {
        .integer => |i| i,
        else => null,
    };
}

fn printRawControlResponse(stdout: std.Io.File, response: []const u8) !void {
    try writeFormatted(stdout, "  control response: {s}", .{response});
    if (response.len == 0 or response[response.len - 1] != '\n') {
        try stdout.writeStreamingAll(zio(), "\n");
    }
}

fn printControlStatus(allocator: std.mem.Allocator, stdout: std.Io.File, response: []const u8) !void {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, response, .{}) catch {
        try stdout.writeStreamingAll(zio(), "meshguard is running.\n");
        try printRawControlResponse(stdout, response);
        return;
    };
    defer parsed.deinit();

    const root = switch (parsed.value) {
        .object => |obj| obj,
        else => {
            try stdout.writeStreamingAll(zio(), "meshguard is running.\n");
            try printRawControlResponse(stdout, response);
            return;
        },
    };

    try stdout.writeStreamingAll(zio(), "meshguard is running.\n");
    if (jsonStringField(root, "pubkey")) |pubkey| {
        if (pubkey.len >= 12) {
            try writeFormatted(stdout, "  public key: {s}...{s}\n", .{ pubkey[0..8], pubkey[pubkey.len - 4 ..] });
        } else {
            try writeFormatted(stdout, "  public key: {s}\n", .{pubkey});
        }
    }
    if (jsonStringField(root, "mesh_ip")) |mesh_ip| {
        try writeFormatted(stdout, "  mesh IP: {s}\n", .{mesh_ip});
    }

    if (root.get("peers")) |peers_value| switch (peers_value) {
        .object => |peers| {
            const alive = jsonIntField(peers, "alive") orelse 0;
            const suspected = jsonIntField(peers, "suspected") orelse 0;
            const dead = jsonIntField(peers, "dead") orelse 0;
            try writeFormatted(stdout, "  peers: {d} alive, {d} suspected, {d} dead\n", .{ alive, suspected, dead });
        },
        else => {},
    };

    if (jsonIntField(root, "queued_msgs")) |qm| {
        if (qm > 0) {
            try writeFormatted(stdout, "  messages: {d} queued\n", .{qm});
        }
    }
}

const FormattedBytes = struct {
    whole: u64,
    frac: u64, // single decimal digit
    unit: []const u8,
};

fn formatBytes(bytes: u64) FormattedBytes {
    if (bytes < 1024) {
        return .{ .whole = bytes, .frac = 0, .unit = "B" };
    } else if (bytes < 1024 * 1024) {
        return .{ .whole = bytes / 1024, .frac = (bytes % 1024) * 10 / 1024, .unit = "KiB" };
    } else if (bytes < 1024 * 1024 * 1024) {
        const mib = bytes / (1024 * 1024);
        const rem = bytes % (1024 * 1024);
        return .{ .whole = mib, .frac = rem * 10 / (1024 * 1024), .unit = "MiB" };
    } else {
        const gib = bytes / (1024 * 1024 * 1024);
        const rem = bytes % (1024 * 1024 * 1024);
        return .{ .whole = gib, .frac = rem * 10 / (1024 * 1024 * 1024), .unit = "GiB" };
    }
}

// ─── Service Access Control ───

const service_usage =
    \\meshguard service — manage service access policies
    \\
    \\USAGE:
    \\  meshguard service <command> [options]
    \\
    \\COMMANDS:
    \\  list                        List all service policies
    \\  allow <proto> <port>        Add an allow rule
    \\  deny <proto> <port>         Add a deny rule
    \\  default <allow|deny>        Set default action (when no rule matches)
    \\  show [peer-name]            Show effective policy for a peer (or global)
    \\  reset                       Remove all service policies
    \\
    \\OPTIONS:
    \\  --peer <name>               Target a specific peer (by alias or pubkey)
    \\  --org <name>                Target an org
    \\  (no flag)                   Target the global policy
    \\
    \\EXAMPLES:
    \\  meshguard service allow tcp 22              # Global: allow SSH
    \\  meshguard service deny all                  # Global: deny everything else
    \\  meshguard service allow --peer node-1 tcp 5432  # Peer: allow Postgres
    \\  meshguard service default deny              # Switch to default-deny
    \\  meshguard service list                      # Show all policies
    \\
;

fn cmdService(allocator: std.mem.Allocator, extra_args: []const []const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    const config_dir = try Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    if (extra_args.len == 0) {
        try stdout.writeStreamingAll(zio(), service_usage);
        return;
    }

    const subcmd = extra_args[0];

    if (std.mem.eql(u8, subcmd, "-h") or std.mem.eql(u8, subcmd, "--help") or std.mem.eql(u8, subcmd, "help")) {
        try stdout.writeStreamingAll(zio(), service_usage);
        return;
    }

    if (std.mem.eql(u8, subcmd, "list")) {
        try cmdServiceList(allocator, config_dir);
        return;
    }

    if (std.mem.eql(u8, subcmd, "default")) {
        if (extra_args.len < 2) {
            try stderr.writeStreamingAll(zio(), "usage: meshguard service default <allow|deny>\n");
            std.process.exit(1);
        }
        try cmdServiceDefault(allocator, config_dir, extra_args[1]);
        return;
    }

    if (std.mem.eql(u8, subcmd, "show")) {
        const target = if (extra_args.len >= 2) extra_args[1] else null;
        try cmdServiceShow(allocator, config_dir, target);
        return;
    }

    if (std.mem.eql(u8, subcmd, "reset")) {
        try cmdServiceReset(allocator, config_dir);
        return;
    }

    if (std.mem.eql(u8, subcmd, "allow") or std.mem.eql(u8, subcmd, "deny")) {
        try cmdServiceAddRule(allocator, config_dir, extra_args);
        return;
    }

    try writeFormatted(stderr, "error: unknown service command '{s}'\n\n", .{subcmd});
    try stdout.writeStreamingAll(zio(), service_usage);
    std.process.exit(1);
}

fn ensureServicesDir(allocator: std.mem.Allocator, config_dir: []const u8) !void {
    const services_dir = try std.fs.path.join(allocator, &.{ config_dir, "services" });
    defer allocator.free(services_dir);
    std.Io.Dir.cwd().createDirPath(zio(), services_dir) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };

    const peer_dir = try std.fs.path.join(allocator, &.{ config_dir, "services", "peer" });
    defer allocator.free(peer_dir);
    std.Io.Dir.cwd().createDirPath(zio(), peer_dir) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };

    const org_dir = try std.fs.path.join(allocator, &.{ config_dir, "services", "org" });
    defer allocator.free(org_dir);
    std.Io.Dir.cwd().createDirPath(zio(), org_dir) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };
}

fn cmdServiceDefault(allocator: std.mem.Allocator, config_dir: []const u8, action: []const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    if (!std.mem.eql(u8, action, "allow") and !std.mem.eql(u8, action, "deny")) {
        try stderr.writeStreamingAll(zio(), "error: default must be 'allow' or 'deny'\n");
        std.process.exit(1);
    }

    try ensureServicesDir(allocator, config_dir);

    const path = try std.fs.path.join(allocator, &.{ config_dir, "services", "default" });
    defer allocator.free(path);

    const file = try std.Io.Dir.createFileAbsolute(zio(), path, .{ .truncate = true });
    defer file.close(zio());
    try file.writeStreamingAll(zio(), action);
    try file.writeStreamingAll(zio(), "\n");

    try writeFormatted(stdout, "Default policy set to: {s}\n", .{action});
}

fn cmdServiceAddRule(allocator: std.mem.Allocator, config_dir: []const u8, args: []const []const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    // Parse: allow/deny [--peer <name>] [--org <name>] <proto> <port>
    const action = args[0]; // "allow" or "deny"
    var peer_target: ?[]const u8 = null;
    var org_target: ?[]const u8 = null;
    var proto_str: ?[]const u8 = null;
    var port_str: ?[]const u8 = null;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--peer") and i + 1 < args.len) {
            i += 1;
            peer_target = args[i];
        } else if (std.mem.eql(u8, args[i], "--org") and i + 1 < args.len) {
            i += 1;
            org_target = args[i];
        } else if (proto_str == null) {
            proto_str = args[i];
        } else if (port_str == null) {
            port_str = args[i];
        }
    }

    if (proto_str == null) {
        try stderr.writeStreamingAll(zio(), "usage: meshguard service allow|deny [--peer <name>] [--org <name>] <proto> [<port>]\n");
        std.process.exit(1);
    }

    // Build the rule line
    var rule_buf: [128]u8 = undefined;
    const rule_line = blk: {
        // "deny all" shorthand
        if (std.mem.eql(u8, proto_str.?, "all") and port_str == null) {
            break :blk std.fmt.bufPrint(&rule_buf, "{s} all\n", .{action}) catch unreachable;
        }
        if (port_str) |ps| {
            break :blk std.fmt.bufPrint(&rule_buf, "{s} {s} {s}\n", .{ action, proto_str.?, ps }) catch unreachable;
        }
        try stderr.writeStreamingAll(zio(), "error: missing port (use a port number, range, or 'all')\n");
        std.process.exit(1);
    };

    // Validate the rule
    const PolicyMod = lib.services.Policy;
    _ = PolicyMod.parseRule(rule_line) catch {
        try stderr.writeStreamingAll(zio(), "error: invalid rule syntax\n");
        std.process.exit(1);
    };

    try ensureServicesDir(allocator, config_dir);

    // Determine target file
    const policy_path = if (peer_target) |peer|
        try std.fmt.allocPrint(allocator, "{s}/services/peer/{s}.policy", .{ config_dir, peer })
    else if (org_target) |org|
        try std.fmt.allocPrint(allocator, "{s}/services/org/{s}.policy", .{ config_dir, org })
    else
        try std.fmt.allocPrint(allocator, "{s}/services/global.policy", .{config_dir});
    defer allocator.free(policy_path);

    // Append rule to file
    const file = std.Io.Dir.createFileAbsolute(zio(), policy_path, .{
        .truncate = false,
        .exclusive = false,
    }) catch |err| {
        try writeFormatted(stderr, "error: cannot open policy file: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    defer file.close(zio());

    // Append at the current end of file.
    const end = (file.stat(zio()) catch |err| {
        try writeFormatted(stderr, "error: cannot stat policy file: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    }).size;
    file.writePositionalAll(zio(), rule_line, end) catch |err| {
        try writeFormatted(stderr, "error: cannot write rule: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };

    // Print confirmation
    const target_desc: []const u8 = if (peer_target) |p| p else if (org_target) |o| o else "global";
    const scope: []const u8 = if (peer_target != null) "peer" else if (org_target != null) "org" else "global";
    try writeFormatted(stdout, "Rule added ({s} '{s}'): {s}", .{ scope, target_desc, rule_line });
}

fn cmdServiceList(allocator: std.mem.Allocator, config_dir: []const u8) !void {
    const stdout = getStdOut();

    const services_dir = try std.fs.path.join(allocator, &.{ config_dir, "services" });
    defer allocator.free(services_dir);

    // Check if services/ exists
    std.Io.Dir.accessAbsolute(zio(), services_dir, .{}) catch {
        try stdout.writeStreamingAll(zio(), "No service policies configured (default: allow all)\n");
        return;
    };

    // Default action
    const default_path = try std.fs.path.join(allocator, &.{ services_dir, "default" });
    defer allocator.free(default_path);
    const default_action = blk: {
        const file = std.Io.Dir.openFileAbsolute(zio(), default_path, .{}) catch break :blk "allow";
        defer file.close(zio());
        var buf: [16]u8 = undefined;
        const n = readAll(file, &buf) catch break :blk "allow";
        const trimmed = std.mem.trim(u8, buf[0..n], " \t\r\n");
        if (std.mem.eql(u8, trimmed, "deny")) break :blk "deny";
        break :blk "allow";
    };
    try writeFormatted(stdout, "Default: {s}\n\n", .{default_action});

    // Global policy
    const global_path = try std.fs.path.join(allocator, &.{ services_dir, "global.policy" });
    defer allocator.free(global_path);
    try printPolicyFile(stdout, global_path, "Global");

    // Peer policies
    const peer_dir = try std.fs.path.join(allocator, &.{ services_dir, "peer" });
    defer allocator.free(peer_dir);
    try printPoliciesInDir(stdout, allocator, peer_dir, "Peer");

    // Org policies
    const org_dir = try std.fs.path.join(allocator, &.{ services_dir, "org" });
    defer allocator.free(org_dir);
    try printPoliciesInDir(stdout, allocator, org_dir, "Org");
}

fn printPolicyFile(stdout: std.Io.File, path: []const u8, label: []const u8) !void {
    const file = std.Io.Dir.openFileAbsolute(zio(), path, .{}) catch return;
    defer file.close(zio());
    var buf: [4096]u8 = undefined;
    const n = readAll(file, &buf) catch return;
    if (n == 0) return;

    try writeFormatted(stdout, "[{s}]\n", .{label});
    var lines = std.mem.splitScalar(u8, buf[0..n], '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0) continue;
        if (trimmed[0] == '#') continue;
        try writeFormatted(stdout, "  {s}\n", .{trimmed});
    }
    try stdout.writeStreamingAll(zio(), "\n");
}

fn printPoliciesInDir(stdout: std.Io.File, allocator: std.mem.Allocator, dir_path: []const u8, scope: []const u8) !void {
    const dir = std.Io.Dir.openDirAbsolute(zio(), dir_path, .{ .iterate = true }) catch return;
    defer dir.close(zio());

    var iter = dir.iterate();
    while (iter.next(zio()) catch null) |entry| {
        if (!std.mem.endsWith(u8, entry.name, ".policy")) continue;

        const name = entry.name[0 .. entry.name.len - 7]; // strip .policy
        const file_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ dir_path, entry.name });
        defer allocator.free(file_path);

        var label_buf: [128]u8 = undefined;
        const label = std.fmt.bufPrint(&label_buf, "{s}: {s}", .{ scope, name }) catch continue;
        try printPolicyFile(stdout, file_path, label);
    }
}

fn cmdServiceShow(allocator: std.mem.Allocator, config_dir: []const u8, target: ?[]const u8) !void {
    const stdout = getStdOut();

    const PolicyMod = lib.services.Policy;
    var policy_diag = PolicyMod.LoadDiagnostics{};
    var filter = PolicyMod.ServiceFilter.loadFromDir(config_dir, &policy_diag) catch |err| {
        try writeFormatted(getStdErr(), "error: service policy {f}: {s}\n", .{ &policy_diag, @errorName(err) });
        std.process.exit(1);
    };
    filter.resolveAliases(config_dir);
    filter.resolveOrgNames(config_dir);

    if (target) |name| {
        try writeFormatted(stdout, "Effective policy for '{s}':\n\n", .{name});

        // Try to resolve peer pubkey from alias
        const ak_path = try std.fmt.allocPrint(allocator, "{s}/authorized_keys/{s}.pub", .{ config_dir, name });
        defer allocator.free(ak_path);

        var peer_pk: [32]u8 = @splat(0);
        var found_peer = false;
        if (std.Io.Dir.openFileAbsolute(zio(), ak_path, .{})) |file| {
            defer file.close(zio());
            var pk_buf: [64]u8 = undefined;
            const n = readAll(file, &pk_buf) catch 0;
            if (n > 0) {
                const trimmed = std.mem.trim(u8, pk_buf[0..n], " \t\r\n");
                if (decodeBase64Exact(32, trimmed, &peer_pk)) |_| {
                    found_peer = true;
                } else |_| {}
            }
        } else |_| {}

        // Test common ports
        const test_ports = [_]struct { port: u16, name: []const u8 }{
            .{ .port = 22, .name = "SSH" },
            .{ .port = 80, .name = "HTTP" },
            .{ .port = 443, .name = "HTTPS" },
            .{ .port = 3306, .name = "MySQL" },
            .{ .port = 5432, .name = "PostgreSQL" },
            .{ .port = 6379, .name = "Redis" },
            .{ .port = 8080, .name = "Alt HTTP" },
            .{ .port = 8443, .name = "Alt HTTPS" },
            .{ .port = 27017, .name = "MongoDB" },
        };

        const pk: [32]u8 = if (found_peer) peer_pk else @splat(0);
        try writeFormatted(stdout, "  {s:<6} {s:<14} {s}\n", .{ "PORT", "SERVICE", "ACCESS" });
        try writeFormatted(stdout, "  {s:<6} {s:<14} {s}\n", .{ "----", "-------", "------" });
        for (test_ports) |tp| {
            const tcp_ok = filter.check(pk, null, .tcp, tp.port);
            try writeFormatted(stdout, "  {d:<6} {s:<14} {s}\n", .{
                @as(usize, tp.port),
                tp.name,
                if (tcp_ok) @as([]const u8, "✓ allow") else @as([]const u8, "✗ deny"),
            });
        }
    } else {
        // Show summary
        try writeFormatted(stdout, "Default: {s}\n", .{
            if (filter.default_action == .allow) @as([]const u8, "allow") else @as([]const u8, "deny"),
        });
        try writeFormatted(stdout, "Global policy: {s}\n", .{
            if (filter.global != null) @as([]const u8, "yes") else @as([]const u8, "no"),
        });
        try writeFormatted(stdout, "Peer policies: {d}\n", .{@as(usize, filter.peer_count)});
        try writeFormatted(stdout, "Org policies: {d}\n", .{@as(usize, filter.org_count)});
    }
}

fn cmdServiceReset(allocator: std.mem.Allocator, config_dir: []const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    const services_dir = try std.fs.path.join(allocator, &.{ config_dir, "services" });
    defer allocator.free(services_dir);

    // Delete everything under services/
    std.Io.Dir.cwd().deleteTree(zio(), services_dir) catch |err| {
        if (err == error.FileNotFound) {
            try stdout.writeStreamingAll(zio(), "No service policies to reset.\n");
            return;
        }
        try writeFormatted(stderr, "error: cannot remove services/: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };

    try stdout.writeStreamingAll(zio(), "Service policies reset (default: allow all)\n");
}

// ─── Config Show ───

fn cmdConfigShow(allocator: std.mem.Allocator) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    const config_dir = Config.defaultConfigDir(allocator) catch {
        try stderr.writeStreamingAll(zio(), "error: cannot determine config directory\n");
        std.process.exit(1);
    };
    defer allocator.free(config_dir);

    try stdout.writeStreamingAll(zio(), "meshguard v" ++ version ++ " — node configuration\n\n");
    try writeFormatted(stdout, "  config dir: {s}/\n", .{config_dir});

    // ─── Identity ───
    const has_identity = blk: {
        if (Identity.load(allocator, config_dir)) |kp| {
            try stdout.writeStreamingAll(zio(), "\n\x1b[1m─── Identity ───────────────────────────────────\x1b[0m\n");

            // Ed25519 public key (base64)
            var pk_b64: [44]u8 = undefined;
            const pub_b64 = std.base64.standard.Encoder.encode(&pk_b64, &kp.public_key.toBytes());
            try writeFormatted(stdout, "  public key (Ed25519):   {s}\n", .{pub_b64});

            // Derive WG X25519 public key from Ed25519 secret key
            const sk_bytes = kp.secret_key.seed();
            var hash: [64]u8 = undefined;
            std.crypto.hash.sha2.Sha512.hash(&sk_bytes, &hash, .{});
            var wg_private_key: [32]u8 = hash[0..32].*;
            wg_private_key[0] &= 248;
            wg_private_key[31] &= 127;
            wg_private_key[31] |= 64;

            const wg_pub = std.crypto.dh.X25519.recoverPublicKey(wg_private_key);
            var wg_b64: [44]u8 = undefined;
            const wg_pub_b64 = std.base64.standard.Encoder.encode(&wg_b64, &wg_pub);
            try writeFormatted(stdout, "  public key (WG X25519): {s}\n", .{wg_pub_b64});

            // Mesh IP
            const pub_key = std.crypto.sign.Ed25519.PublicKey.fromBytes(kp.public_key.toBytes()) catch unreachable;
            const mesh_ip = lib.wireguard.Ip.deriveFromPubkey(pub_key);
            var ip_buf: [15]u8 = undefined;
            const ip_str = lib.wireguard.Ip.formatIp(mesh_ip, &ip_buf);
            try writeFormatted(stdout, "  mesh IP:                {s}\n", .{ip_str});

            break :blk true;
        } else |_| {
            break :blk false;
        }
    };

    if (!has_identity) {
        try stdout.writeStreamingAll(zio(), "\n  ⚠ No identity found. Run 'meshguard keygen' to create one.\n");
    }

    // ─── Org Membership (node.cert) ───
    const cert_path = std.fs.path.join(allocator, &.{ config_dir, "node.cert" }) catch null;
    defer if (cert_path) |p| allocator.free(p);

    if (cert_path) |cp| {
        if (lib.identity.Org.loadCertificate(allocator, cp)) |cert| {
            try stdout.writeStreamingAll(zio(), "\n\x1b[1m─── Org Membership ─────────────────────────────\x1b[0m\n");

            var org_b64: [44]u8 = undefined;
            const org_pub_b64 = std.base64.standard.Encoder.encode(&org_b64, &cert.org_pubkey);
            try writeFormatted(stdout, "  org public key: {s}\n", .{org_pub_b64});
            try writeFormatted(stdout, "  cert version:   v{d}\n", .{cert.version});

            const node_name = cert.getName();
            try writeFormatted(stdout, "  node name:      {s}\n", .{node_name});

            const domain = lib.identity.Org.deriveOrgDomain(cert.org_pubkey);
            var domain_buf: [64]u8 = undefined;
            const mesh_domain = lib.identity.Org.formatMeshDomain(node_name, domain, &domain_buf);
            try writeFormatted(stdout, "  mesh domain:    {s}\n", .{mesh_domain});

            try writeFormatted(stdout, "  issued at:      {d}\n", .{cert.issued_at});
            if (cert.expires_at == 0) {
                try stdout.writeStreamingAll(zio(), "  expires:        never\n");
            } else {
                try writeFormatted(stdout, "  expires:        {d}\n", .{cert.expires_at});
            }

            if (cert.boundWgPubkey()) |wg_pubkey| {
                var wg_b64: [44]u8 = undefined;
                const wg_pub_b64 = std.base64.standard.Encoder.encode(&wg_b64, &wg_pubkey);
                try writeFormatted(stdout, "  wg public key:  {s}\n", .{wg_pub_b64});
            }

            if (cert.isDelegated()) {
                var issuer_b64: [44]u8 = undefined;
                const issuer_pub_b64 = std.base64.standard.Encoder.encode(&issuer_b64, &cert.issuer_pubkey);
                try writeFormatted(stdout, "  issuer key:     {s}\n", .{issuer_pub_b64});
            }

            if (!cert.isValid()) {
                try stdout.writeStreamingAll(zio(), "  ⚠ certificate is EXPIRED or INVALID\n");
            }
        } else |_| {}
    }

    // ─── Org Admin (org/org.pub) ───
    if (lib.identity.Org.loadOrgKeyPair(allocator, config_dir)) |org_kp| {
        try stdout.writeStreamingAll(zio(), "\n\x1b[1m─── Org Admin ──────────────────────────────────\x1b[0m\n");

        var org_pk_b64: [44]u8 = undefined;
        const org_pk_str = std.base64.standard.Encoder.encode(&org_pk_b64, &org_kp.public_key.toBytes());
        try writeFormatted(stdout, "  org public key: {s}\n", .{org_pk_str});

        const org_domain = lib.identity.Org.deriveOrgDomain(org_kp.public_key.toBytes());
        try writeFormatted(stdout, "  org domain:     {s}.mesh\n", .{org_domain});
    } else |_| {}

    // ─── Trusted Peers ───
    const peers = lib.identity.Trust.loadAuthorizedKeys(allocator, config_dir) catch &.{};
    defer {
        for (peers) |peer| {
            allocator.free(peer.name);
        }
        allocator.free(peers);
    }

    if (peers.len > 0) {
        try stdout.writeStreamingAll(zio(), "\n");
        try writeFormatted(stdout, "\x1b[1m─── Trusted Peers ({d}) ──────────────────────────\x1b[0m\n", .{peers.len});
        for (peers) |peer| {
            var peer_b64: [44]u8 = undefined;
            const peer_str = std.base64.standard.Encoder.encode(&peer_b64, &peer.public_key.toBytes());
            try writeFormatted(stdout, "  • {s: <12} {s}\n", .{ peer.name, peer_str });
        }
    }

    // ─── Trusted Orgs ───
    const orgs = lib.identity.Trust.loadTrustedOrgs(allocator, config_dir) catch &.{};
    defer {
        for (orgs) |org| {
            allocator.free(org.name);
        }
        allocator.free(orgs);
    }

    if (orgs.len > 0) {
        try stdout.writeStreamingAll(zio(), "\n");
        try writeFormatted(stdout, "\x1b[1m─── Trusted Orgs ({d}) ───────────────────────────\x1b[0m\n", .{orgs.len});
        for (orgs) |org| {
            var org_b64_buf: [44]u8 = undefined;
            const org_str = std.base64.standard.Encoder.encode(&org_b64_buf, &org.public_key);
            const org_dom = lib.identity.Org.deriveOrgDomain(org.public_key);
            try writeFormatted(stdout, "  • {s: <12} {s}  ({s}.mesh)\n", .{ org.name, org_str, org_dom });
        }
    }

    // ─── Vouched Nodes ───
    const vouch_dir = std.fs.path.join(allocator, &.{ config_dir, "vouched" }) catch null;
    defer if (vouch_dir) |vd| allocator.free(vd);

    if (vouch_dir) |vd| {
        if (std.Io.Dir.openDirAbsolute(zio(), vd, .{ .iterate = true })) |dir| {
            defer dir.close(zio());
            var vouch_count: usize = 0;
            var iter = dir.iterate();
            while (iter.next(zio()) catch null) |entry| {
                if (std.mem.endsWith(u8, entry.name, ".vouch")) vouch_count += 1;
            }
            if (vouch_count > 0) {
                try stdout.writeStreamingAll(zio(), "\n");
                try writeFormatted(stdout, "\x1b[1m─── Vouched Nodes ({d}) ──────────────────────────\x1b[0m\n", .{vouch_count});
                try writeFormatted(stdout, "  {d} pending vouch(es)\n", .{vouch_count});
            }
        } else |_| {}
    }

    // ─── Org Revocations ───
    if (lib.identity.Org.loadOrgRevocations(allocator, config_dir)) |revocations| {
        defer allocator.free(revocations);
        if (revocations.len > 0) {
            try stdout.writeStreamingAll(zio(), "\n");
            try writeFormatted(stdout, "\x1b[1m─── Org Revocations ({d}) ───────────────────────\x1b[0m\n", .{revocations.len});
            try writeFormatted(stdout, "  {d} pending revocation(s)\n", .{revocations.len});
        }
    } else |_| {}

    try stdout.writeStreamingAll(zio(), "\n");
}

/// Compare two semver strings "X.Y.Z" — returns true if `remote` is strictly newer than `current`.
fn isNewerVersion(current: []const u8, remote: []const u8) bool {
    const cur = parseSemver(current) orelse return false;
    const rem = parseSemver(remote) orelse return false;
    if (rem[0] != cur[0]) return rem[0] > cur[0];
    if (rem[1] != cur[1]) return rem[1] > cur[1];
    return rem[2] > cur[2];
}

fn parseSemver(s: []const u8) ?[3]u32 {
    var parts: [3]u32 = .{ 0, 0, 0 };
    var rest = s;
    for (0..3) |i| {
        const dot = std.mem.indexOfScalar(u8, rest, '.');
        const part = if (dot) |d| rest[0..d] else rest;
        parts[i] = std.fmt.parseInt(u32, part, 10) catch return null;
        rest = if (dot) |d| rest[d + 1 ..] else rest[rest.len..];
    }
    return parts;
}

/// Release asset for this build's platform, or null where `upgrade` is unsupported.
const upgrade_asset: ?[]const u8 = blk: {
    const b = @import("builtin");
    if (b.os.tag != .linux) break :blk null;
    break :blk switch (b.cpu.arch) {
        .x86_64 => "meshguard-linux-amd64",
        .aarch64 => "meshguard-linux-arm64",
        else => null,
    };
};

const upgrade_install_path = "/usr/local/bin/meshguard";
const upgrade_install_dir = "/usr/local/bin";
const upgrade_repo_url = "https://github.com/igorls/meshguard";

/// POSIX mode bits for a file created by this process; Windows has no mode bits.
fn filePermissions(comptime mode: comptime_int) std.Io.File.Permissions {
    if (comptime !@hasDecl(std.Io.File.Permissions, "fromMode")) return .default_file;
    return .fromMode(mode);
}

/// Runs a command, waits for it, and returns true when it exited with status 0.
/// The child's stderr is inherited so the user sees why a download failed.
fn runQuietly(argv: []const []const u8) bool {
    const term = spawnAndWaitChild(.{ .argv = argv, .stdout = .ignore, .stderr = .inherit }) catch return false;
    return childExitedSuccessfully(term);
}

/// Runs a command and captures its stdout (up to buf.len bytes) without touching the file system.
fn runCaptureStdout(argv: []const []const u8, buf: []u8) !usize {
    var child = try spawnChild(.{ .argv = argv, .stdout = .pipe, .stderr = .ignore });
    defer child.kill(zio());
    const n = readAll(child.stdout.?, buf) catch 0;
    const term = child.wait(zio()) catch return error.CommandFailed;
    if (!childExitedSuccessfully(term)) return error.CommandFailed;
    return n;
}

/// Extracts "tag_name" from the GitHub release JSON. Only tags shaped like
/// `v1.2.3` (letters, digits, '.', '-', '_') are accepted, since the tag becomes
/// part of a URL path.
fn parseReleaseTag(json: []const u8) ?[]const u8 {
    const key = "\"tag_name\"";
    const key_pos = std.mem.indexOf(u8, json, key) orelse return null;
    var scan = key_pos + key.len;
    while (scan < json.len and (json[scan] == ':' or json[scan] == ' ')) : (scan += 1) {}
    if (scan >= json.len or json[scan] != '"') return null;
    scan += 1;
    const end = std.mem.indexOfScalarPos(u8, json, scan, '"') orelse return null;
    const tag = json[scan..end];
    if (tag.len < 2 or tag.len > 64 or tag[0] != 'v' or !std.ascii.isDigit(tag[1])) return null;
    for (tag[1..]) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '-' or c == '_')) return null;
    }
    return tag;
}

/// Finds the SHA-256 listed for `name` in sha256sum-format text ("<hex>  <name>",
/// a leading '*' marks binary mode).
fn expectedChecksumFor(manifest: []const u8, name: []const u8) ?[64]u8 {
    var lines = std.mem.splitScalar(u8, manifest, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        const split = std.mem.indexOfAny(u8, line, " \t") orelse continue;
        const hash = line[0..split];
        var file_name = std.mem.trim(u8, line[split..], " \t");
        if (file_name.len > 0 and file_name[0] == '*') file_name = file_name[1..];
        if (!std.mem.eql(u8, file_name, name)) continue;
        if (hash.len != 64) return null;
        var out: [64]u8 = undefined;
        for (hash, 0..) |c, i| out[i] = std.ascii.toLower(c);
        return out;
    }
    return null;
}

fn sha256File(path: []const u8, out: *[32]u8) !void {
    const file = try std.Io.Dir.openFileAbsolute(zio(), path, .{});
    defer file.close(zio());
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var reader = file.reader(zio(), &.{});
    var chunk: [16 * 1024]u8 = undefined;
    while (true) {
        const n = reader.interface.readSliceShort(&chunk) catch return error.ReadFailed;
        if (n == 0) break;
        hasher.update(chunk[0..n]);
    }
    hasher.final(out);
}

fn cmdUpgrade(allocator: std.mem.Allocator) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    if (upgrade_asset) |asset| {
        try writeFormatted(stdout, "meshguard upgrade\n  current version: {s}\n", .{version});
        performUpgrade(allocator, asset) catch {
            try stderr.writeStreamingAll(zio(), "error: upgrade failed; the installed binary was not changed\n");
            std.process.exit(1);
        };
    } else {
        try stderr.writeStreamingAll(zio(), "error: 'upgrade' is only available in the Linux amd64 and arm64 release builds\n");
        try writeFormatted(stderr, "  download the asset for this platform from {s}/releases and verify it against checksums.txt\n", .{upgrade_repo_url});
        std.process.exit(1);
    }
}

/// Downloads the latest release into a private staging file next to the installed
/// binary, verifies it against the release's checksums.txt, and swaps it in with an
/// atomic rename. Nothing is executed or installed before the checksum matches, and
/// nothing is written under /tmp where another local user could race the download.
fn performUpgrade(allocator: std.mem.Allocator, asset: []const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    // 1. Latest release tag, read from curl's stdout (no temporary file).
    try stdout.writeStreamingAll(zio(), "  checking for updates...\n");
    const api_buf = try allocator.alloc(u8, 1024 * 1024);
    defer allocator.free(api_buf);
    const api_len = runCaptureStdout(&.{ "curl", "-fsSL", "https://api.github.com/repos/igorls/meshguard/releases/latest" }, api_buf) catch {
        try stderr.writeStreamingAll(zio(), "error: failed to fetch the latest release from GitHub (is curl installed? is the network up?)\n");
        return error.UpgradeFailed;
    };
    const tag = parseReleaseTag(api_buf[0..api_len]) orelse {
        try stderr.writeStreamingAll(zio(), "error: could not parse a release tag from the GitHub API response\n");
        return error.UpgradeFailed;
    };
    const latest = tag[1..];
    try writeFormatted(stdout, "  latest version:  {s}\n", .{latest});

    if (std.mem.eql(u8, latest, version)) {
        try stdout.writeStreamingAll(zio(), "  ✓ already up to date\n");
        return;
    }
    if (!isNewerVersion(version, latest)) {
        try writeFormatted(stdout, "  ✓ already up to date (local {s} >= remote {s})\n", .{ version, latest });
        return;
    }

    // 2. Private staging files inside the install directory: it is root-owned and
    //    not world-writable, and it is on the same file system as the target, so
    //    the final swap can be an atomic rename.
    var suffix_bytes: [8]u8 = undefined;
    zio().random(&suffix_bytes);
    const suffix = std.fmt.bytesToHex(suffix_bytes, .lower);
    var staged_buf: [128]u8 = undefined;
    const staged_path = try std.fmt.bufPrint(&staged_buf, "{s}/.meshguard-upgrade-{s}", .{ upgrade_install_dir, suffix });
    var manifest_buf: [160]u8 = undefined;
    const manifest_path = try std.fmt.bufPrint(&manifest_buf, "{s}.sha256", .{staged_path});

    const create_options: std.Io.Dir.CreateFileOptions = .{ .exclusive = true, .permissions = filePermissions(0o600) };
    const staged_file = std.Io.Dir.createFileAbsolute(zio(), staged_path, create_options) catch |err| {
        switch (err) {
            error.AccessDenied, error.PermissionDenied => try writeFormatted(stderr, "error: cannot write to {s}; run with sudo\n", .{upgrade_install_dir}),
            else => try writeFormatted(stderr, "error: cannot create the staging file in {s}: {s}\n", .{ upgrade_install_dir, @errorName(err) }),
        }
        return error.UpgradeFailed;
    };
    staged_file.close(zio());
    var installed = false;
    defer if (!installed) deleteFileAbsoluteNoErr(staged_path);
    const manifest_file = std.Io.Dir.createFileAbsolute(zio(), manifest_path, create_options) catch |err| {
        try writeFormatted(stderr, "error: cannot create the checksum file in {s}: {s}\n", .{ upgrade_install_dir, @errorName(err) });
        return error.UpgradeFailed;
    };
    manifest_file.close(zio());
    defer deleteFileAbsoluteNoErr(manifest_path);

    // 3. Download the binary and the release manifest from the same tag.
    var url_buf: [256]u8 = undefined;
    const download_url = try std.fmt.bufPrint(&url_buf, "{s}/releases/download/{s}/{s}", .{ upgrade_repo_url, tag, asset });
    var manifest_url_buf: [256]u8 = undefined;
    const manifest_url = try std.fmt.bufPrint(&manifest_url_buf, "{s}/releases/download/{s}/checksums.txt", .{ upgrade_repo_url, tag });

    try writeFormatted(stdout, "\n  downloading {s} ({s})...\n", .{ tag, asset });
    if (!runQuietly(&.{ "curl", "-fSL", "-o", staged_path, download_url })) {
        try stderr.writeStreamingAll(zio(), "error: download failed\n");
        return error.UpgradeFailed;
    }
    if (!runQuietly(&.{ "curl", "-fsSL", "-o", manifest_path, manifest_url })) {
        try writeFormatted(stderr, "error: could not download checksums.txt for {s}; refusing to install an unverified binary\n", .{tag});
        return error.UpgradeFailed;
    }

    // 4. Verify before anything is executed or installed.
    try stdout.writeStreamingAll(zio(), "  verifying checksum...\n");
    var manifest_data: [16 * 1024]u8 = undefined;
    const manifest_len = blk: {
        const file = std.Io.Dir.openFileAbsolute(zio(), manifest_path, .{}) catch return error.UpgradeFailed;
        defer file.close(zio());
        break :blk readAll(file, &manifest_data) catch 0;
    };
    const expected = expectedChecksumFor(manifest_data[0..manifest_len], asset) orelse {
        try writeFormatted(stderr, "error: checksums.txt for {s} has no usable entry for {s}; refusing to install\n", .{ tag, asset });
        return error.UpgradeFailed;
    };
    var digest: [32]u8 = undefined;
    sha256File(staged_path, &digest) catch {
        try stderr.writeStreamingAll(zio(), "error: could not read the downloaded binary\n");
        return error.UpgradeFailed;
    };
    const actual = std.fmt.bytesToHex(digest, .lower);
    if (!std.mem.eql(u8, &expected, &actual)) {
        try writeFormatted(stderr, "error: checksum mismatch for {s}\n  expected: {s}\n  actual:   {s}\n  The download is corrupt or has been tampered with. Nothing was installed.\n", .{ asset, &expected, &actual });
        return error.UpgradeFailed;
    }
    try stdout.writeStreamingAll(zio(), "  ✓ checksum verified\n");

    // 5. Make it executable and sanity-check the verified binary.
    {
        const file = std.Io.Dir.openFileAbsolute(zio(), staged_path, .{ .mode = .read_write }) catch return error.UpgradeFailed;
        defer file.close(zio());
        file.setPermissions(zio(), filePermissions(0o755)) catch return error.UpgradeFailed;
    }
    {
        var ver_buf: [128]u8 = undefined;
        const ver_len = runCaptureStdout(&.{ staged_path, "version" }, &ver_buf) catch {
            try stderr.writeStreamingAll(zio(), "error: the downloaded binary does not run on this system\n");
            return error.UpgradeFailed;
        };
        const ver_str = std.mem.trimEnd(u8, ver_buf[0..ver_len], "\n\r \t");
        try writeFormatted(stdout, "  downloaded: {s}\n", .{ver_str});
    }

    // 6. Stop the service, swap atomically, restart.
    try stdout.writeStreamingAll(zio(), "\n  stopping meshguard service...\n");
    _ = runQuietly(&.{ "systemctl", "stop", "meshguard" });
    sleepNs(std.time.ns_per_s);

    try stdout.writeStreamingAll(zio(), "  installing new binary...\n");
    std.Io.Dir.renameAbsolute(staged_path, upgrade_install_path, zio()) catch |err| {
        try writeFormatted(stderr, "error: failed to install the new binary: {s}\n", .{@errorName(err)});
        _ = runQuietly(&.{ "systemctl", "start", "meshguard" });
        return error.UpgradeFailed;
    };
    installed = true;

    try stdout.writeStreamingAll(zio(), "  restarting meshguard service...\n");
    if (runQuietly(&.{ "systemctl", "start", "meshguard" })) {
        try stdout.writeStreamingAll(zio(), "  ✓ meshguard service restarted\n");
    } else {
        try stderr.writeStreamingAll(zio(), "  warning: service restart failed — start manually\n");
    }

    try stdout.writeStreamingAll(zio(), "\n  ✓ upgrade complete\n");
    try writeFormatted(stdout, "  {s} → {s}\n", .{ version, latest });
}

test "parseReleaseTag accepts release tags and rejects path tricks" {
    try std.testing.expectEqualStrings("v0.10.0", parseReleaseTag("{\"url\":\"x\",\"tag_name\": \"v0.10.0\",\"name\":\"y\"}").?);
    try std.testing.expectEqualStrings("v1.2.3-rc.1", parseReleaseTag("{\"tag_name\":\"v1.2.3-rc.1\"}").?);
    try std.testing.expect(parseReleaseTag("{\"tag_name\":\"../../evil\"}") == null);
    try std.testing.expect(parseReleaseTag("{\"tag_name\":\"v0.1/x\"}") == null);
    try std.testing.expect(parseReleaseTag("{\"tag_name\":\"0.1.0\"}") == null);
    try std.testing.expect(parseReleaseTag("{\"tag_name\":\"v\"}") == null);
    try std.testing.expect(parseReleaseTag("{\"name\":\"v0.1.0\"}") == null);
}

test "expectedChecksumFor reads sha256sum manifests" {
    const manifest =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  meshguard-linux-arm64\n" ++
        "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789 *meshguard-linux-amd64\r\n" ++
        "deadbeef  wintun.dll\n";
    const amd64 = expectedChecksumFor(manifest, "meshguard-linux-amd64").?;
    try std.testing.expectEqualStrings("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", &amd64);
    const arm64 = expectedChecksumFor(manifest, "meshguard-linux-arm64").?;
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", &arm64);
    try std.testing.expect(expectedChecksumFor(manifest, "wintun.dll") == null); // malformed digest
    try std.testing.expect(expectedChecksumFor(manifest, "meshguard-macos-arm64") == null);
}

test "P0-4 decodeBase64Exact rejects unpadded 44-char and oversized inputs without overflow" {
    var out: [32]u8 = @splat(0xCC);
    const valid_key: [32]u8 = @splat(0x42);
    var valid_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&valid_b64, &valid_key);
    try decodeBase64Exact(32, &valid_b64, &out);
    try std.testing.expectEqualSlices(u8, &valid_key, &out);

    // 44 unpadded Base64 chars decode to 33 bytes -> previously overflowed [32]u8 by 1 byte!
    const unpadded_44: [44]u8 = @splat('A');
    try std.testing.expectError(error.InvalidLength, decodeBase64Exact(32, &unpadded_44, &out));

    // Oversized 200-char Base64 string -> previously overflowed stack buffer in cmdServiceShow!
    const oversized: [200]u8 = @splat('A');
    try std.testing.expectError(error.InvalidLength, decodeBase64Exact(32, &oversized, &out));

    // Malformed Base64 characters with valid 32-byte padded length
    var invalid_chars: [44]u8 = @splat('!');
    invalid_chars[43] = '=';
    try std.testing.expectError(error.InvalidBase64, decodeBase64Exact(32, &invalid_chars, &out));
}

test "P0-3 lookupPeerSlotByIpLocked routes both IPv4 and IPv6 mesh packets" {
    const X = std.crypto.dh.X25519;
    const priv: [32]u8 = @splat(7);
    var dev = lib.wireguard.Device.WgDevice.init(priv, X.recoverPublicKey(priv));
    const peer_wg = X.recoverPublicKey(@as([32]u8, @splat(9)));
    const mesh_ip4 = [4]u8{ 10, 99, 12, 34 };
    const mesh_ip6 = [16]u8{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34 };
    const ep = @import("protocol/messages.zig").Endpoint.initV4(.{ 198, 51, 100, 1 }, 51821);
    const slot = try dev.addPeerWithEndpoint(@as([32]u8, @splat(5)), peer_wg, ep, mesh_ip4, mesh_ip6);

    var pkt4: [40]u8 = @splat(0);
    pkt4[0] = 0x45;
    pkt4[16..20].* = mesh_ip4;
    try std.testing.expectEqual(@as(?usize, slot), lookupPeerSlotByIpLocked(&dev, &pkt4));

    var pkt6: [60]u8 = @splat(0);
    pkt6[0] = 0x60;
    pkt6[24..40].* = mesh_ip6;
    try std.testing.expectEqual(@as(?usize, slot), lookupPeerSlotByIpLocked(&dev, &pkt6));

    // Truncated IPv6 packet (<40B) and unknown destination return null cleanly
    try std.testing.expectEqual(@as(?usize, null), lookupPeerSlotByIpLocked(&dev, pkt6[0..39]));
    pkt6[39] = 0x99;
    try std.testing.expectEqual(@as(?usize, null), lookupPeerSlotByIpLocked(&dev, &pkt6));
}

test "DP-2 ServiceFilter.isAllowAll and hasOrgPolicies match allow-all, empty global, and active policies" {
    var sf = lib.services.Policy.ServiceFilter{};
    try std.testing.expect(sf.isAllowAll());
    try std.testing.expect(!sf.hasOrgPolicies());

    // Empty global policy (e.g. comment-only global.policy) still qualifies as allow-all.
    sf.global = lib.services.Policy.Policy{};
    try std.testing.expect(sf.isAllowAll());

    sf.default_action = .deny;
    try std.testing.expect(!sf.isAllowAll());

    sf.default_action = .allow;
    sf.peer_count = 1;
    try std.testing.expect(!sf.isAllowAll());
    try std.testing.expect(!sf.hasOrgPolicies());

    sf.peer_count = 0;
    sf.org_count = 1;
    try std.testing.expect(!sf.isAllowAll());
    try std.testing.expect(sf.hasOrgPolicies());
}

test "P0-5 tickWgRekeyAndExpiry transmits 120s rekey initiation and retires 180s stale tunnels" {
    const prev_io = runtime_io;
    runtime_io = std.Io.Threaded.global_single_threaded.io();
    defer runtime_io = prev_io;

    const X = std.crypto.dh.X25519;
    const Tunnel = lib.wireguard.Tunnel;
    const Endpoint = @import("protocol/messages.zig").Endpoint;

    var alice_sock = try lib.net.Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer alice_sock.close();
    var bob_sock = try lib.net.Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer bob_sock.close();

    const alice_priv: [32]u8 = @splat(0x11);
    const alice_pub = X.recoverPublicKey(alice_priv);
    const bob_priv: [32]u8 = @splat(0x22);
    const bob_pub = X.recoverPublicKey(bob_priv);
    const alice_id: [32]u8 = @splat(0xA1);
    const bob_id: [32]u8 = @splat(0xB2);

    var alice_dev = lib.wireguard.Device.WgDevice.init(alice_priv, alice_pub);
    defer alice_dev.deinit();
    var bob_dev = lib.wireguard.Device.WgDevice.init(bob_priv, bob_pub);
    defer bob_dev.deinit();

    const alice_ip = [4]u8{ 10, 99, 0, 1 };
    const bob_ip = [4]u8{ 10, 99, 0, 2 };
    const alice_ep = Endpoint.initV4(.{ 127, 0, 0, 1 }, alice_sock.port);
    const bob_ep = Endpoint.initV4(.{ 127, 0, 0, 1 }, bob_sock.port);

    const alice_slot = try alice_dev.addPeerWithEndpoint(bob_id, bob_pub, bob_ep, bob_ip, @splat(0));
    _ = try bob_dev.addPeerWithEndpoint(alice_id, alice_pub, alice_ep, alice_ip, @splat(0));

    var membership = lib.discovery.Membership.MembershipTable.init(std.testing.allocator, 5000);
    defer membership.deinit();
    var swim = lib.discovery.Swim.SwimProtocol.init(&membership, alice_sock, .{}, alice_id, alice_pub, alice_ip, alice_sock.port, null);
    defer swim.deinit();

    // Establish initial tunnel at t0.
    const t0: i128 = 1_000_000 * std.time.ns_per_s;
    const init0 = try alice_dev.initiateHandshakeAt(alice_slot, t0);
    const resp0 = try bob_dev.handleInitiationFromEndpointAt(&init0, alice_ep, t0);
    _ = try alice_dev.handleResponseFromEndpointAt(&resp0.response, bob_ep, t0);

    // Before 120s: tickWgRekeyAndExpiry emits nothing.
    try std.testing.expectEqual(@as(usize, 0), tickWgRekeyAndExpiry(&swim, &alice_dev, &alice_sock, t0 + Tunnel.REKEY_AFTER_TIME_NS - 1));

    // At 120s: tickWgRekeyAndExpiry generates and transmits a 148-byte WireGuard Type 1 initiation.
    const t_rekey = t0 + Tunnel.REKEY_AFTER_TIME_NS;
    try std.testing.expectEqual(@as(usize, 1), tickWgRekeyAndExpiry(&swim, &alice_dev, &alice_sock, t_rekey));

    // Bob receives the 148-byte rekey initiation over loopback UDP.
    var recv_buf: [256]u8 = undefined;
    var received: ?[]const u8 = null;
    var tries: usize = 0;
    while (tries < 50) : (tries += 1) {
        if (try bob_sock.recvFrom(&recv_buf)) |pkt| {
            received = pkt.data;
            break;
        }
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(2 * std.time.ns_per_ms), .awake) catch {};
    }
    try std.testing.expect(received != null);
    try std.testing.expectEqual(@as(usize, @sizeOf(lib.wireguard.Noise.HandshakeInitiation)), received.?.len);

    // Complete the rekey handshake so Alice rotates old active_tunnel -> previous_tunnel.
    var rekey_init: lib.wireguard.Noise.HandshakeInitiation = undefined;
    @memcpy(std.mem.asBytes(&rekey_init), received.?);
    const resp1 = try bob_dev.handleInitiationFromEndpointAt(&rekey_init, alice_ep, t_rekey);
    _ = try alice_dev.handleResponseFromEndpointAt(&resp1.response, bob_ep, t_rekey);
    try std.testing.expect(alice_dev.peers[alice_slot].?.previous_tunnel != null);

    // At 180s (REJECT_AFTER_TIME): tickWgRekeyAndExpiry expires and zeroes previous_tunnel.
    const t_expire = t0 + Tunnel.REJECT_AFTER_TIME_NS;
    try std.testing.expectEqual(@as(usize, 0), tickWgRekeyAndExpiry(&swim, &alice_dev, &alice_sock, t_expire));
    try std.testing.expect(alice_dev.peers[alice_slot].?.previous_tunnel == null);
}

test "DP-2 & P0-5 processGroDatagram promotes next_tunnel on keepalive and decrypts previous_tunnel handover" {
    if (comptime @import("builtin").target.os.tag != .linux) return;
    const prev_io = runtime_io;
    runtime_io = std.Io.Threaded.global_single_threaded.io();
    defer runtime_io = prev_io;

    const X = std.crypto.dh.X25519;
    const Tunnel = lib.wireguard.Tunnel;
    const Endpoint = @import("protocol/messages.zig").Endpoint;

    var dummy_sock = try lib.net.Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer dummy_sock.close();

    const alice_priv: [32]u8 = @splat(0x33);
    const alice_pub = X.recoverPublicKey(alice_priv);
    const bob_priv: [32]u8 = @splat(0x44);
    const bob_pub = X.recoverPublicKey(bob_priv);
    const alice_id: [32]u8 = @splat(0xC3);
    const bob_id: [32]u8 = @splat(0xD4);
    const alice_ip = [4]u8{ 10, 99, 1, 1 };
    const bob_ip = [4]u8{ 10, 99, 1, 2 };
    const ep = Endpoint.initV4(.{ 127, 0, 0, 1 }, dummy_sock.port);

    var alice_dev = lib.wireguard.Device.WgDevice.init(alice_priv, alice_pub);
    defer alice_dev.deinit();
    var bob_dev = lib.wireguard.Device.WgDevice.init(bob_priv, bob_pub);
    defer bob_dev.deinit();

    const alice_slot = try alice_dev.addPeerWithEndpoint(bob_id, bob_pub, ep, bob_ip, @splat(0));
    const bob_slot = try bob_dev.addPeerWithEndpoint(alice_id, alice_pub, ep, alice_ip, @splat(0));

    // Initial handshake at t0.
    const t0: i128 = 2_000_000 * std.time.ns_per_s;
    const init0 = try alice_dev.initiateHandshakeAt(alice_slot, t0);
    const resp0 = try bob_dev.handleInitiationFromEndpointAt(&init0, ep, t0);
    _ = try alice_dev.handleResponseFromEndpointAt(&resp0.response, ep, t0);

    // Capture an in-flight old-key packet before Alice switches to the rekeyed session.
    var old_ip: [48]u8 = @splat(0);
    old_ip[0] = 0x45;
    std.mem.writeInt(u16, old_ip[2..4], 48, .big);
    old_ip[12..16].* = alice_ip;
    old_ip[16..20].* = bob_ip;
    old_ip[20] = 0xAA;
    var old_ct: [128]u8 = undefined;
    const old_ct_len = try alice_dev.encryptForPeerWithTime(alice_slot, &old_ip, &old_ct, t0 + Tunnel.REKEY_AFTER_TIME_NS);

    // Live 120s rekey: Bob stages responder keys in `next_tunnel` (awaiting RX confirmation).
    const t_rekey = t0 + Tunnel.REKEY_AFTER_TIME_NS;
    const init1 = try alice_dev.initiateHandshakeAt(alice_slot, t_rekey);
    const resp1 = try bob_dev.handleInitiationFromEndpointAt(&init1, ep, t_rekey);
    _ = try alice_dev.handleResponseFromEndpointAt(&resp1.response, ep, t_rekey);

    const new_bob_idx = bob_dev.peers[bob_slot].?.next_tunnel.?.keys.sending_index;
    const old_bob_idx = bob_dev.peers[bob_slot].?.active_tunnel.?.keys.sending_index;
    try std.testing.expect(bob_dev.peers[bob_slot].?.next_tunnel != null);
    try std.testing.expect(bob_dev.peers[bob_slot].?.next_tunnel_promote_on_rx);

    // Segment 1: new-key IPv4 packet (same 80B ciphertext size as old_ct for GRO coalescing).
    var new_ip: [48]u8 = @splat(0);
    new_ip[0] = 0x45;
    std.mem.writeInt(u16, new_ip[2..4], 48, .big);
    new_ip[12..16].* = alice_ip;
    new_ip[16..20].* = bob_ip;
    new_ip[20] = 0xBB;
    var new_ct: [128]u8 = undefined;
    const new_ct_len = try alice_dev.encryptForPeerWithTime(alice_slot, &new_ip, &new_ct, t_rekey);
    try std.testing.expectEqual(old_ct_len, new_ct_len);

    // Segment 2: 0-byte WireGuard §6.2 keepalive on the new key (32B ciphertext, trailing short GRO seg).
    var ka_ct: [64]u8 = undefined;
    const ka_ct_len = try alice_dev.encryptForPeerWithTime(alice_slot, &.{}, &ka_ct, t_rekey);
    try std.testing.expectEqual(@as(usize, 32), ka_ct_len);

    // Coalesce [new_ct, old_ct, ka_ct] into one GRO buffer (segment_size = new_ct_len).
    var gro_buf: [256]u8 = undefined;
    @memcpy(gro_buf[0..new_ct_len], new_ct[0..new_ct_len]);
    @memcpy(gro_buf[new_ct_len .. new_ct_len + old_ct_len], old_ct[0..old_ct_len]);
    @memcpy(gro_buf[new_ct_len + old_ct_len .. new_ct_len + old_ct_len + ka_ct_len], ka_ct[0..ka_ct_len]);
    const gro_total = new_ct_len + old_ct_len + ka_ct_len;

    var membership = lib.discovery.Membership.MembershipTable.init(std.testing.allocator, 5000);
    defer membership.deinit();
    var swim = lib.discovery.Swim.SwimProtocol.init(&membership, dummy_sock, .{}, bob_id, bob_pub, bob_ip, dummy_sock.port, null);
    defer swim.deinit();
    const dummy_tun = lib.net.Tun.TunDevice{ .fd = -1, .name = @splat(0), .name_len = 0, .vnet_hdr = false };
    var decrypt_storage: [8][1500]u8 = undefined;
    var decrypt_lens: [8]usize = undefined;
    var n_decrypted: usize = 0;
    const sf = lib.services.Policy.ServiceFilter{};

    processGroDatagram(
        gro_buf[0..gro_total],
        @intCast(new_ct_len),
        .{ 127, 0, 0, 1 },
        dummy_sock.port,
        &bob_dev,
        &swim,
        &dummy_sock,
        &dummy_tun,
        std.Io.File.stdout(),
        &decrypt_storage,
        &decrypt_lens,
        &n_decrypted,
        &sf,
        t_rekey,
    );

    // Both IPv4 packets (new + in-flight old) decrypted; 0-byte keepalive did NOT consume a TUN slot.
    try std.testing.expectEqual(@as(usize, 2), n_decrypted);
    try std.testing.expectEqual(@as(usize, 48), decrypt_lens[0]);
    try std.testing.expectEqual(@as(u8, 0xBB), decrypt_storage[0][20]);
    try std.testing.expectEqual(@as(usize, 48), decrypt_lens[1]);
    try std.testing.expectEqual(@as(u8, 0xAA), decrypt_storage[1][20]);

    // Post-unlock promoteNextTunnel promoted next_tunnel -> active_tunnel and rotated old active -> previous_tunnel!
    const bob_peer = bob_dev.peers[bob_slot].?;
    try std.testing.expect(bob_peer.next_tunnel == null);
    try std.testing.expectEqual(new_bob_idx, bob_peer.active_tunnel.?.keys.sending_index);
    try std.testing.expectEqual(old_bob_idx, bob_peer.previous_tunnel.?.keys.sending_index);

    // Verify a standalone 0-byte keepalive also triggers next_tunnel promotion on a fresh rekey!
    const t_rekey2 = t_rekey + Tunnel.REKEY_AFTER_TIME_NS;
    const init2 = try alice_dev.initiateHandshakeAt(alice_slot, t_rekey2);
    const resp2 = try bob_dev.handleInitiationFromEndpointAt(&init2, ep, t_rekey2);
    _ = try alice_dev.handleResponseFromEndpointAt(&resp2.response, ep, t_rekey2);
    const new_bob_idx2 = bob_dev.peers[bob_slot].?.next_tunnel.?.keys.sending_index;

    var ka2_ct: [64]u8 = undefined;
    const ka2_len = try alice_dev.encryptForPeerWithTime(alice_slot, &.{}, &ka2_ct, t_rekey2);
    n_decrypted = 0;
    processGroDatagram(
        ka2_ct[0..ka2_len],
        0,
        .{ 127, 0, 0, 1 },
        dummy_sock.port,
        &bob_dev,
        &swim,
        &dummy_sock,
        &dummy_tun,
        std.Io.File.stdout(),
        &decrypt_storage,
        &decrypt_lens,
        &n_decrypted,
        &sf,
        t_rekey2,
    );
    try std.testing.expectEqual(@as(usize, 0), n_decrypted);
    try std.testing.expect(bob_dev.peers[bob_slot].?.next_tunnel == null);
    try std.testing.expectEqual(new_bob_idx2, bob_dev.peers[bob_slot].?.active_tunnel.?.keys.sending_index);
}

test "W4-DP3 processGroDatagram batches replay_lock safely: W1 bad-MAC isolation, duplicate rejection, out-of-order acceptance" {
    if (comptime @import("builtin").target.os.tag != .linux) return;
    const prev_io = runtime_io;
    runtime_io = std.Io.Threaded.global_single_threaded.io();
    defer runtime_io = prev_io;

    const X = std.crypto.dh.X25519;
    const Endpoint = @import("protocol/messages.zig").Endpoint;

    var dummy_sock = try lib.net.Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer dummy_sock.close();

    const alice_priv: [32]u8 = @splat(0x55);
    const alice_pub = X.recoverPublicKey(alice_priv);
    const bob_priv: [32]u8 = @splat(0x66);
    const bob_pub = X.recoverPublicKey(bob_priv);
    const alice_id: [32]u8 = @splat(0xE5);
    const bob_id: [32]u8 = @splat(0xF6);
    const alice_ip = [4]u8{ 10, 99, 8, 1 };
    const bob_ip = [4]u8{ 10, 99, 8, 2 };
    const ep = Endpoint.initV4(.{ 127, 0, 0, 1 }, dummy_sock.port);

    var alice_dev = lib.wireguard.Device.WgDevice.init(alice_priv, alice_pub);
    defer alice_dev.deinit();
    var bob_dev = lib.wireguard.Device.WgDevice.init(bob_priv, bob_pub);
    defer bob_dev.deinit();

    const alice_slot = try alice_dev.addPeerWithEndpoint(bob_id, bob_pub, ep, bob_ip, @splat(0));
    const bob_slot = try bob_dev.addPeerWithEndpoint(alice_id, alice_pub, ep, alice_ip, @splat(0));

    const t0: i128 = 3_000_000 * std.time.ns_per_s;
    const init0 = try alice_dev.initiateHandshakeAt(alice_slot, t0);
    const resp0 = try bob_dev.handleInitiationFromEndpointAt(&init0, ep, t0);
    _ = try alice_dev.handleResponseFromEndpointAt(&resp0.response, ep, t0);

    // Encrypt 4 equal-sized 48B IPv4 packets (counters 0..3) so they pack into one GRO buffer
    var cts: [4][128]u8 = undefined;
    var seg_len: usize = 0;
    for (0..4) |i| {
        var ip: [48]u8 = @splat(0);
        ip[0] = 0x45;
        std.mem.writeInt(u16, ip[2..4], 48, .big);
        ip[12..16].* = alice_ip;
        ip[16..20].* = bob_ip;
        ip[20] = @intCast(0xA0 + i);
        seg_len = try alice_dev.encryptForPeerWithTime(alice_slot, &ip, &cts[i], t0 + 1);
    }

    // Forged high-counter packet with invalid MAC
    var forged = cts[0];
    std.mem.writeInt(u64, forged[8..16], 777_777, .little);
    forged[seg_len - 1] ^= 0x55;

    // Pack 6 equal-size GRO segments: [forged(777k), pkt2, pkt0, dup(pkt2), pkt3, pkt1]
    const segs = [_][]const u8{
        forged[0..seg_len],
        cts[2][0..seg_len],
        cts[0][0..seg_len],
        cts[2][0..seg_len], // duplicate counter 2 inside the SAME GRO burst
        cts[3][0..seg_len],
        cts[1][0..seg_len],
    };
    var gro_buf: [6 * 128]u8 = undefined;
    for (segs, 0..) |s, idx| {
        @memcpy(gro_buf[idx * seg_len ..][0..seg_len], s);
    }

    var membership = lib.discovery.Membership.MembershipTable.init(std.testing.allocator, 5000);
    defer membership.deinit();
    var swim = lib.discovery.Swim.SwimProtocol.init(&membership, dummy_sock, .{}, bob_id, bob_pub, bob_ip, dummy_sock.port, null);
    defer swim.deinit();
    const dummy_tun = lib.net.Tun.TunDevice{ .fd = -1, .name = @splat(0), .name_len = 0, .vnet_hdr = false };
    var decrypt_storage: [8][1500]u8 = undefined;
    var decrypt_lens: [8]usize = undefined;
    var n_decrypted: usize = 0;
    const sf = lib.services.Policy.ServiceFilter{};

    processGroDatagram(
        gro_buf[0 .. segs.len * seg_len],
        @intCast(seg_len),
        .{ 127, 0, 0, 1 },
        dummy_sock.port,
        &bob_dev,
        &swim,
        &dummy_sock,
        &dummy_tun,
        std.Io.File.stdout(),
        &decrypt_storage,
        &decrypt_lens,
        &n_decrypted,
        &sf,
        t0 + 2,
    );

    // Expect 4 compacted valid packets in order [pkt2, pkt0, pkt3, pkt1]
    try std.testing.expectEqual(@as(usize, 4), n_decrypted);
    const expected_markers = [_]u8{ 0xA2, 0xA0, 0xA3, 0xA1 };
    for (expected_markers, 0..) |marker, idx| {
        try std.testing.expectEqual(@as(usize, 48), decrypt_lens[idx]);
        try std.testing.expectEqual(marker, decrypt_storage[idx][20]);
    }
    // Replay window advanced to counter 3, NOT forged 777_777!
    try std.testing.expectEqual(@as(u64, 3), bob_dev.peers[bob_slot].?.active_tunnel.?.replay_window.counter);
}

test "W4-DP2 resolveEncryptWorkers auto-selects safe multi-core default and honors explicit overrides" {
    // Omitted (auto): serial on 1-core hosts, min(4, max(2, cpu/2)) on multi-core hosts
    try std.testing.expectEqual(@as(usize, 0), resolveEncryptWorkers(null, 0));
    try std.testing.expectEqual(@as(usize, 0), resolveEncryptWorkers(null, 1));
    try std.testing.expectEqual(@as(usize, 2), resolveEncryptWorkers(null, 2));
    try std.testing.expectEqual(@as(usize, 2), resolveEncryptWorkers(null, 4));
    try std.testing.expectEqual(@as(usize, 3), resolveEncryptWorkers(null, 6));
    try std.testing.expectEqual(@as(usize, 4), resolveEncryptWorkers(null, 8));
    try std.testing.expectEqual(@as(usize, 4), resolveEncryptWorkers(null, 16));
    try std.testing.expectEqual(@as(usize, 4), resolveEncryptWorkers(null, 32));

    // Explicit overrides (including 0 = serial mode and clamping above MAX_ENCRYPT_WORKERS)
    try std.testing.expectEqual(@as(usize, 0), resolveEncryptWorkers(0, 32));
    try std.testing.expectEqual(@as(usize, 1), resolveEncryptWorkers(1, 32));
    try std.testing.expectEqual(@as(usize, 8), resolveEncryptWorkers(8, 32));
    try std.testing.expectEqual(MAX_ENCRYPT_WORKERS, resolveEncryptWorkers(99, 32));
}

test "DP-3 prepareCoalescedHeader preserves final TCP PSH flag and updates IP/GSO headers" {
    if (comptime @import("builtin").target.os.tag != .linux) return;
    const Offload = lib.net.Offload;

    var first: [140]u8 = @splat(0);
    var last: [140]u8 = @splat(0);
    first[0] = 0x45;
    std.mem.writeInt(u16, first[2..4], 140, .big);
    first[6] = 0x40;
    first[8] = 64;
    first[9] = 6; // TCP
    first[12..16].* = .{ 10, 99, 0, 1 };
    first[16..20].* = .{ 10, 99, 0, 2 };
    first[32] = 0x50;
    first[33] = 0x10; // ACK only

    last = first;
    last[33] = 0x18; // ACK | PSH on final segment

    var vhdr_bytes: [Offload.VNET_HDR_LEN]u8 = undefined;
    var hdr_buf: [120]u8 = undefined;
    const hdr_len = prepareCoalescedHeader(&first, &last, 20, 20, 240, 100, &vhdr_bytes, &hdr_buf);
    try std.testing.expectEqual(@as(usize, 40), hdr_len);
    // Final segment PSH flag MUST be preserved on coalesced header
    try std.testing.expectEqual(@as(u8, 0x18), hdr_buf[33]);
    // Updated IPv4 total_len and valid header checksum
    try std.testing.expectEqual(@as(u16, 240), std.mem.readInt(u16, hdr_buf[2..4], .big));
    try std.testing.expectEqual(@as(u16, 0xFFFF), Offload.inetChecksum(hdr_buf[0..20], 0));
    // Verify virtio_net_hdr metadata
    const vhdr: *const Offload.VirtioNetHdr = @ptrCast(@alignCast(&vhdr_bytes));
    try std.testing.expectEqual(Offload.GSO_TCPV4, vhdr.gso_type);
    try std.testing.expectEqual(@as(u16, 100), vhdr.gso_size);
    try std.testing.expectEqual(@as(u16, 40), vhdr.hdr_len);
    try std.testing.expectEqual(Offload.F_NEEDS_CSUM, vhdr.flags);
}

test {
    // Ensure LAN discovery tests execute as part of `zig build test` on all platforms.
    _ = lib.discovery.Lan;
}

test "P0-9 TrustReload reloads revocations, services policies, rejects bad policy, and clears deleted node.cert" {
    const prev_io = runtime_io;
    runtime_io = std.Io.Threaded.global_single_threaded.io();
    defer runtime_io = prev_io;

    const allocator = std.testing.allocator;
    const Org = lib.identity.Org;
    const Trust = lib.identity.Trust;
    const ServicePolicy = lib.services.Policy;

    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    const log_path = try std.fs.path.join(allocator, &.{ tmp_path, "reload.log" });
    defer allocator.free(log_path);
    const log_file = try std.Io.Dir.createFileAbsolute(zio(), log_path, .{});
    defer log_file.close(zio());

    var sock = try lib.net.Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer sock.close();

    const DeadCounter = struct {
        dead_count: usize = 0,
        last_dead: [32]u8 = @splat(0),

        fn onJoin(_: *anyopaque, _: *const lib.discovery.Membership.Peer) void {}
        fn onDead(raw: *anyopaque, pubkey: [32]u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.dead_count += 1;
            self.last_dead = pubkey;
        }
        fn onPunched(_: *anyopaque, _: *const lib.discovery.Membership.Peer, _: @import("protocol/messages.zig").Endpoint) void {}
    };
    var dead_counter = DeadCounter{};

    const our_kp = lib.identity.Keys.generate();
    const victim_kp = lib.identity.Keys.generate();
    const org_kp = Org.generateOrgKeyPair();
    const org_pk = org_kp.public_key.toBytes();
    const our_pk = our_kp.public_key.toBytes();
    const victim_pk = victim_kp.public_key.toBytes();

    var membership = lib.discovery.Membership.MembershipTable.init(allocator, 15000);
    defer membership.deinit();
    var swim = lib.discovery.Swim.SwimProtocol.init(
        &membership,
        sock,
        .{},
        our_pk,
        @splat(0x22),
        .{ 10, 99, 0, 1 },
        51830,
        .{
            .ctx = @ptrCast(&dead_counter),
            .onPeerJoin = DeadCounter.onJoin,
            .onPeerDead = DeadCounter.onDead,
            .onPeerPunched = DeadCounter.onPunched,
        },
    );
    defer swim.deinit();

    // 1. Seed trusted_orgs/acme.org, node.cert, and services/global.policy (allow tcp 22, deny all).
    var org_b64: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&org_b64, &org_pk);
    try Trust.addTrustedOrg(allocator, tmp_path, &org_b64, "acme");

    const our_cert = try Org.issueCertificate(org_kp, our_pk, "self-node", 0);
    const cert_path = try std.fs.path.join(allocator, &.{ tmp_path, "node.cert" });
    defer allocator.free(cert_path);
    try Org.saveCertificate(allocator, cert_path, &our_cert);

    try tmp_dir.dir.createDirPath(zio(), "services");
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "services/global.policy", .data = "allow tcp 22\ndeny all\n" });

    var sf = ServicePolicy.ServiceFilter{};
    var reloader = TrustReload{
        .allocator = allocator,
        .config_dir = tmp_path,
        .stdout = log_file,
        .service_filter = &sf,
    };

    try reloader.reload(&swim);
    try std.testing.expect(swim.enforce_trust);
    try std.testing.expectEqual(@as(usize, 1), swim.trusted_orgs.items.len);
    try std.testing.expect(swim.our_org_cert != null);
    try std.testing.expect(!sf.isAllowAll());
    try std.testing.expect(sf.check(victim_pk, org_pk, .tcp, 22));
    try std.testing.expect(!sf.check(victim_pk, org_pk, .tcp, 8080));

    // 2. Add an org-certified alive peer, verify reload without revocation keeps it alive,
    //    then drop a revocation in revoked/, delete node.cert, and switch services/global.policy
    //    to allow tcp 443 only.
    const victim_cert = try Org.issueCertificate(org_kp, victim_pk, "victim", 0);
    var victim_cert_wire: [lib.protocol.Messages.ORG_CERT_WIRE_SIZE]u8 = undefined;
    victim_cert.serialize(&victim_cert_wire);
    try membership.upsert(.{
        .pubkey = victim_pk,
        .name = "",
        .state = .alive,
        .gossip_endpoint = @import("protocol/messages.zig").Endpoint.initV4(.{ 127, 0, 0, 1 }, 51822),
        .wg_pubkey = @splat(0x33),
        .mesh_ip = .{ 10, 99, 0, 2 },
        .mesh_ip6 = lib.wireguard.Ip.deriveIpv6FromPubkeyBytes(victim_pk),
        .wg_port = 51830,
        .lamport = 1,
        .last_seen_ns = 1,
        .suspected_at_ns = null,
        .last_rtt_ns = null,
        .handshake_complete = true,
        .org_pubkey = org_pk,
        .cert_expires_at = 0,
    });
    try reloader.reload(&swim);
    try std.testing.expectEqual(@as(usize, 0), dead_counter.dead_count);
    try std.testing.expectEqual(lib.discovery.Membership.PeerState.alive, membership.peers.get(victim_pk).?.state);

    const rev = try Org.issueOrgRevoke(org_kp, victim_pk, 2, 100);
    const rev_path = try Org.saveOrgRevoke(allocator, tmp_path, rev);
    defer allocator.free(rev_path);
    try std.Io.Dir.cwd().deleteFile(zio(), cert_path);
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "services/global.policy", .data = "allow tcp 443\ndeny all\n" });

    try reloader.reload(&swim);
    // Deleted node.cert MUST clear our_org_cert.
    try std.testing.expect(swim.our_org_cert == null);
    // Revocation MUST be loaded, retained, and immediately evict the revoked peer.
    try std.testing.expectEqual(@as(usize, 1), swim.org_revokes.items.len);
    try std.testing.expectEqual(@as(usize, 1), dead_counter.dead_count);
    try std.testing.expectEqualSlices(u8, &victim_pk, &dead_counter.last_dead);
    try std.testing.expectEqual(lib.discovery.Membership.PeerState.dead, membership.peers.get(victim_pk).?.state);
    // Updated service policy MUST take effect.
    try std.testing.expect(!sf.check(victim_pk, org_pk, .tcp, 22));
    try std.testing.expect(sf.check(victim_pk, org_pk, .tcp, 443));

    // 3. Removing the .revoke file and reloading MUST clear stale revocations via replaceRevocations.
    try std.Io.Dir.cwd().deleteFile(zio(), rev_path);
    try reloader.reload(&swim);
    try std.testing.expectEqual(@as(usize, 0), swim.org_revokes.items.len);
    try std.testing.expectEqual(@as(usize, 0), swim.revoked_nodes.items.len);

    // 4. Corrupt services/global.policy -> reload MUST keep existing good policy intact!
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "services/global.policy", .data = "bogus_action tcp 9999\n" });
    try reloader.reload(&swim);
    try std.testing.expect(!sf.check(victim_pk, org_pk, .tcp, 22));
    try std.testing.expect(sf.check(victim_pk, org_pk, .tcp, 443));
}

test "P0-10 & P0-14 loadStartupTrust and loadServiceFilterForUp enforce fail-closed defaults and kernel guard" {
    const prev_io = runtime_io;
    runtime_io = std.Io.Threaded.global_single_threaded.io();
    defer runtime_io = prev_io;

    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    // 1. Empty trust dirs on non-relay without --open MUST refuse to start (fail-closed).
    try std.testing.expectError(error.EmptyTrustList, loadStartupTrust(allocator, tmp_path, false, false, null));

    // 2. Empty trust dirs on --relay without --open is allowed (starts closed).
    var relay_trust = try loadStartupTrust(allocator, tmp_path, false, true, null);
    defer relay_trust.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), relay_trust.authorized_peers.len);
    try std.testing.expectEqual(@as(usize, 0), relay_trust.trusted_orgs.len);

    // 3. Explicit --open is allowed on empty trust dirs.
    var open_trust = try loadStartupTrust(allocator, tmp_path, true, false, null);
    defer open_trust.deinit(allocator);

    // 4. Kernel mode with empty services/ succeeds; with active services/ policy fails fast.
    var diag = lib.services.Policy.LoadDiagnostics{};
    const empty_sf = try loadServiceFilterForUp(tmp_path, true, false, &diag);
    try std.testing.expect(empty_sf.isAllowAll());

    try tmp_dir.dir.createDirPath(zio(), "services");
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "services/global.policy", .data = "allow tcp 22\ndeny all\n" });
    try std.testing.expectError(error.KernelModeServicePolicyUnsupported, loadServiceFilterForUp(tmp_path, true, false, &diag));
    // Userspace mode (use_kernel_wg = false) accepts the same policy.
    const user_sf = try loadServiceFilterForUp(tmp_path, false, false, &diag);
    try std.testing.expect(!user_sf.isAllowAll());

    // 5. Real filesystem error on trusted_orgs/ (regular file where dir expected) MUST NOT be swallowed.
    try tmp_dir.dir.writeFile(zio(), .{ .sub_path = "trusted_orgs", .data = "not a directory" });
    var trust_diag = StartupTrustDiag{};
    try std.testing.expectError(error.NotDir, loadStartupTrust(allocator, tmp_path, false, true, &trust_diag));
    try std.testing.expectEqualStrings("trusted_orgs/", trust_diag.source);
}

test "P0-14 kernelEventLoop serves STATUS, RELOAD, and STOP over Unix control socket" {
    if (comptime @import("builtin").target.os.tag != .linux) return;
    const prev_io = runtime_io;
    runtime_io = std.Io.Threaded.global_single_threaded.io();
    defer runtime_io = prev_io;

    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try tmp_dir.dir.realPathFileAlloc(zio(), ".", allocator);
    defer allocator.free(tmp_path);

    // Keep the Unix socket path under /tmp so it stays well within sockaddr_un.sun_path (108 bytes).
    var rand_bytes: [8]u8 = undefined;
    zio().random(&rand_bytes);
    const sock_path = try std.fmt.allocPrint(allocator, "/tmp/mg-kloop-{x}.sock", .{std.fmt.bytesToHex(rand_bytes, .lower)});
    defer allocator.free(sock_path);
    defer std.Io.Dir.cwd().deleteFile(zio(), sock_path) catch {};

    const log_path = try std.fs.path.join(allocator, &.{ tmp_path, "kernel-ctrl.log" });
    defer allocator.free(log_path);
    const log_file = try std.Io.Dir.createFileAbsolute(zio(), log_path, .{});
    defer log_file.close(zio());

    var udp_sock = try lib.net.Udp.UdpSocket.bindAddr(.{ 127, 0, 0, 1 }, 0);
    defer udp_sock.close();

    var membership = lib.discovery.Membership.MembershipTable.init(allocator, 15000);
    defer membership.deinit();

    var control = try lib.services.Control.ControlSocket.init(
        allocator,
        &membership,
        @splat(0x41),
        .{ 10, 99, 0, 9 },
        @splat(0x42),
        sock_path,
    );
    defer control.deinit(allocator);

    var swim = lib.discovery.Swim.SwimProtocol.init(
        &membership,
        udp_sock,
        .{},
        @splat(0x41),
        @splat(0x43),
        .{ 10, 99, 0, 9 },
        51830,
        null,
    );
    defer swim.deinit();
    // Start with a non-null org cert; there is no node.cert in tmp_path, so RELOAD must clear it.
    swim.setOrgCert(@splat(0xAB));
    control.setStopFlag(&swim.running);

    const HookCtx = struct {
        reloader: TrustReload,
        reloads_done: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

        fn run(raw: *anyopaque, s: *lib.discovery.Swim.SwimProtocol) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            TrustReload.run(@ptrCast(&self.reloader), s);
            _ = self.reloads_done.fetchAdd(1, .release);
        }
    };
    var hook_ctx = HookCtx{
        .reloader = .{
            .allocator = allocator,
            .config_dir = tmp_path,
            .stdout = log_file,
        },
    };
    swim.reload_hook = .{ .ctx = @ptrCast(&hook_ctx), .run = HookCtx.run };
    control.reload_flag = &swim.reload_requested;
    try control.listen();

    const sendUnixLine = struct {
        fn send(path: []const u8, cmd: []const u8, out: []u8) !usize {
            const fd = std.c.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
            if (fd < 0) return error.SocketCreateFailed;
            defer _ = std.c.close(fd);

            var addr = std.mem.zeroes(posix.sockaddr.un);
            addr.family = posix.AF.UNIX;
            @memcpy(addr.path[0..path.len], path);
            const addr_len: posix.socklen_t = @intCast(@offsetOf(posix.sockaddr.un, "path") + path.len + 1);
            if (std.c.connect(fd, @ptrCast(&addr), addr_len) != 0) return error.ConnectFailed;

            var written: usize = 0;
            while (written < cmd.len) {
                const rc = std.c.write(fd, cmd[written..].ptr, cmd.len - written);
                if (rc <= 0) return error.WriteFailed;
                written += @intCast(rc);
            }

            var used: usize = 0;
            while (used < out.len) {
                const rc = std.c.read(fd, out[used..].ptr, out.len - used);
                if (rc <= 0) break;
                used += @intCast(rc);
                if (std.mem.indexOfScalar(u8, out[0..used], '\n')) |nl_idx| return nl_idx + 1;
            }
            return used;
        }
    }.send;

    const loop_thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *lib.discovery.Swim.SwimProtocol, c: *lib.services.Control.ControlSocket) void {
            kernelEventLoop(s, c) catch {};
        }
    }.run, .{ &swim, &control });
    var joined = false;
    defer if (!joined) {
        swim.stop();
        loop_thread.join();
    };

    var resp_buf: [2048]u8 = undefined;
    const status_len = try sendUnixLine(sock_path, "STATUS\n", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..status_len], "\"running\":true") != null);

    const reload_len = try sendUnixLine(sock_path, "RELOAD\n", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..reload_len], "\"reloading\":true") != null);

    var reloaded = false;
    for (0..50) |_| {
        if (hook_ctx.reloads_done.load(.acquire) >= 1) {
            reloaded = true;
            break;
        }
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(10 * std.time.ns_per_ms), .awake) catch {};
    }
    try std.testing.expect(reloaded);

    const stop_len = try sendUnixLine(sock_path, "STOP\n", &resp_buf);
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..stop_len], "\"ok\":true") != null);

    loop_thread.join();
    joined = true;

    // Checked race-free after kernelEventLoop exited: deleted node.cert cleared our_org_cert.
    try std.testing.expect(swim.our_org_cert == null);
}

// ─── Agent & E2EE Messaging Commands ───

const parsePubkey = lib.services.Control.parsePubkey;
const appendJsonEscaped = lib.services.Control.appendJsonEscaped;

fn findJsonStringField(json: []const u8, field: []const u8) ?[]const u8 {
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

fn unescapeJsonString(input: []const u8, out: []u8) usize {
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

const ShellResult = struct {
    exit_code: u8,
    stdout: []const u8,
    stderr: []const u8,
};

fn readCapped(file: std.Io.File, buf: []u8) usize {
    var reader = file.reader(zio(), &.{});
    var stored: usize = 0;
    var scrap: [512]u8 = undefined;
    while (true) {
        if (stored < buf.len) {
            const n = reader.interface.readSliceShort(buf[stored..]) catch break;
            if (n == 0) break;
            stored += n;
        } else {
            const n = reader.interface.readSliceShort(&scrap) catch break;
            if (n == 0) break;
        }
    }
    return stored;
}

const StderrReader = struct {
    file: std.Io.File,
    buf: []u8,
    read: usize = 0,

    fn run(self: *@This()) void {
        self.read = readCapped(self.file, self.buf);
    }
};

fn executeShellCommand(
    command: []const u8,
    out_buf: []u8,
    err_buf: []u8,
) ShellResult {
    const is_win = comptime @import("builtin").target.os.tag == .windows;
    const argv: []const []const u8 = if (is_win)
        &.{ "cmd.exe", "/c", command }
    else
        &.{ "/bin/sh", "-c", command };

    var child = spawnChild(.{
        .argv = argv,
        .stdout = .pipe,
        .stderr = .pipe,
    }) catch {
        const err_msg = "failed to spawn shell process";
        const copy_len = @min(err_msg.len, err_buf.len);
        @memcpy(err_buf[0..copy_len], err_msg[0..copy_len]);
        return .{
            .exit_code = 127,
            .stdout = "",
            .stderr = err_buf[0..copy_len],
        };
    };
    defer child.kill(zio());

    var stderr_ctx = StderrReader{
        .file = child.stderr.?,
        .buf = err_buf,
    };
    const stderr_thread = std.Thread.spawn(.{}, StderrReader.run, .{&stderr_ctx}) catch null;

    const out_read = if (child.stdout) |f| readCapped(f, out_buf) else 0;
    if (stderr_thread) |t| {
        t.join();
    }
    const err_read = if (stderr_thread != null) stderr_ctx.read else (if (child.stderr) |f| readCapped(f, err_buf) else 0);

    const term = child.wait(zio()) catch {
        return .{
            .exit_code = 1,
            .stdout = out_buf[0..out_read],
            .stderr = err_buf[0..err_read],
        };
    };

    const code = childExitCode(term) orelse 1;
    return .{
        .exit_code = code,
        .stdout = out_buf[0..out_read],
        .stderr = err_buf[0..err_read],
    };
}

fn cmdAppSend(allocator: std.mem.Allocator, args: []const [:0]const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    if (args.len < 3) {
        try stderr.writeStreamingAll(zio(), "usage: meshguard appsend <peer-pubkey-hex-or-b64> <channel> <message...>\n");
        std.process.exit(1);
    }

    const peer_key = args[0];
    const channel = args[1];
    const message = try std.mem.join(allocator, " ", args[2..]);
    defer allocator.free(message);

    if (!lib.protocol.AppChannel.isValidChannel(channel)) {
        try stderr.writeStreamingAll(zio(), "error: invalid channel name (use [a-z0-9._-], length 1-64)\n");
        std.process.exit(1);
    }

    if (std.mem.indexOfAny(u8, message, "\r\n") != null) {
        try stderr.writeStreamingAll(zio(), "error: message payload cannot contain unescaped newline characters. Please escape newlines as \\n.\n");
        std.process.exit(1);
    }

    var cmd_buf: [2048]u8 = undefined;
    const cmd = std.fmt.bufPrint(&cmd_buf, "APPSEND {s} {s} {s}\n", .{ peer_key, channel, message }) catch {
        try stderr.writeStreamingAll(zio(), "error: application payload too large for control command\n");
        std.process.exit(1);
    };

    var resp_buf: [1024]u8 = undefined;
    const resp_len = lib.services.Control.sendControlCommand(allocator, cmd, &resp_buf) catch |err| {
        try writeFormatted(stderr, "error: failed to communicate with meshguard daemon: {s}\n", .{@errorName(err)});
        try stderr.writeStreamingAll(zio(), "  hint: ensure meshguard daemon is running ('meshguard up')\n");
        std.process.exit(1);
    };

    const resp = resp_buf[0..resp_len];
    if (std.mem.indexOf(u8, resp, "\"ok\":true") != null) {
        try stdout.writeStreamingAll(zio(), "✓ Application message sent.\n");
    } else {
        if (findJsonStringField(resp, "error")) |err_desc| {
            try writeFormatted(stderr, "error: {s}\n", .{err_desc});
        } else {
            try writeFormatted(stderr, "error: {s}\n", .{resp});
        }
        std.process.exit(1);
    }
}

fn cmdAppRecv(allocator: std.mem.Allocator, args: []const [:0]const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    var channel: ?[]const u8 = null;
    var wait_ms: u32 = 0;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (channel == null) {
            channel = args[i]; // The required first argument may itself begin with '-'.
        } else if (std.mem.eql(u8, args[i], "--wait") and i + 1 < args.len) {
            i += 1;
            wait_ms = std.fmt.parseInt(u32, args[i], 10) catch 0;
        } else if (!std.mem.startsWith(u8, args[i], "-")) {
            wait_ms = std.fmt.parseInt(u32, args[i], 10) catch wait_ms;
        }
    }

    const ch = channel orelse {
        try stderr.writeStreamingAll(zio(), "usage: meshguard apprecv <channel> [--wait <ms>]\n");
        std.process.exit(1);
    };
    if (!lib.protocol.AppChannel.isValidChannel(ch)) {
        try stderr.writeStreamingAll(zio(), "error: invalid channel name (use [a-z0-9._-], length 1-64)\n");
        std.process.exit(1);
    }

    var cmd_buf: [96]u8 = undefined;
    const cmd = std.fmt.bufPrint(&cmd_buf, "APPRECV {s}", .{ch}) catch unreachable;

    var resp_buf: [lib.services.Control.MAX_MESSAGE_RESPONSE]u8 = undefined;
    const start_ms = @as(i64, @intCast(std.Io.Timestamp.now(zio(), .real).toMilliseconds()));
    const deadline_ms = start_ms + @as(i64, wait_ms);

    while (true) {
        const resp_len = lib.services.Control.sendControlCommand(allocator, cmd, &resp_buf) catch |err| {
            try writeFormatted(stderr, "error: failed to communicate with meshguard daemon: {s}\n", .{@errorName(err)});
            std.process.exit(1);
        };

        const resp = resp_buf[0..resp_len];
        if (std.mem.indexOf(u8, resp, "\"empty\":true") == null) {
            if (findJsonStringField(resp, "error")) |err_desc| {
                try writeFormatted(stderr, "error: {s}\n", .{err_desc});
                std.process.exit(1);
            }

            const message = try std.json.parseFromSlice(struct { sender: []const u8, data: []const u8 }, allocator, resp, .{ .ignore_unknown_fields = true });
            defer message.deinit();
            try writeFormatted(stdout, "From: {s}\nChannel: {s}\nPayload:\n{s}\n", .{ message.value.sender, ch, message.value.data });
            return;
        }

        const now_ms = @as(i64, @intCast(std.Io.Timestamp.now(zio(), .real).toMilliseconds()));
        if (now_ms >= deadline_ms) break;
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(100 * std.time.ns_per_ms), .awake) catch {};
    }

    try stdout.writeStreamingAll(zio(), "(no messages)\n");
}

fn cmdAppInfo(allocator: std.mem.Allocator) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    var resp_buf: [256]u8 = undefined;
    const resp_len = lib.services.Control.sendControlCommand(allocator, "APPINFO", &resp_buf) catch |err| {
        try writeFormatted(stderr, "error: failed to communicate with meshguard daemon: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    try stdout.writeStreamingAll(zio(), resp_buf[0..resp_len]);
}

fn cmdSend(allocator: std.mem.Allocator, args: []const [:0]const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    if (args.len < 2) {
        try stderr.writeStreamingAll(zio(), "usage: meshguard send <peer-pubkey-hex-or-b64> <message...>\n");
        std.process.exit(1);
    }

    const peer_key = args[0];
    const message = try std.mem.join(allocator, " ", args[1..]);
    defer allocator.free(message);

    if (std.mem.indexOfAny(u8, message, "\r\n") != null) {
        try stderr.writeStreamingAll(zio(), "error: message payload cannot contain unescaped newline characters. Please escape newlines as \\n.\n");
        std.process.exit(1);
    }

    var cmd_buf: [2048]u8 = undefined;
    const cmd = std.fmt.bufPrint(&cmd_buf, "SEND {s} {s}\n", .{ peer_key, message }) catch {
        try stderr.writeStreamingAll(zio(), "error: message payload too large (max 1024 bytes)\n");
        std.process.exit(1);
    };

    var resp_buf: [1024]u8 = undefined;
    const resp_len = lib.services.Control.sendControlCommand(allocator, cmd, &resp_buf) catch |err| {
        try writeFormatted(stderr, "error: failed to communicate with meshguard daemon: {s}\n", .{@errorName(err)});
        try stderr.writeStreamingAll(zio(), "  hint: ensure meshguard daemon is running ('meshguard up')\n");
        std.process.exit(1);
    };

    const resp = resp_buf[0..resp_len];
    if (std.mem.indexOf(u8, resp, "\"ok\":true") != null) {
        try stdout.writeStreamingAll(zio(), "✓ Message sent.\n");
    } else {
        if (findJsonStringField(resp, "error")) |err_desc| {
            try writeFormatted(stderr, "error: {s}\n", .{err_desc});
        } else {
            try writeFormatted(stderr, "error: {s}\n", .{resp});
        }
        std.process.exit(1);
    }
}

fn cmdRecv(allocator: std.mem.Allocator, args: []const [:0]const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    var wait_ms: u32 = 0;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--wait") and i + 1 < args.len) {
            i += 1;
            wait_ms = std.fmt.parseInt(u32, args[i], 10) catch 0;
        } else if (!std.mem.startsWith(u8, args[i], "-")) {
            wait_ms = std.fmt.parseInt(u32, args[i], 10) catch 0;
        }
    }

    var resp_buf: [4096]u8 = undefined;
    const start_ms = @as(i64, @intCast(std.Io.Timestamp.now(zio(), .real).toMilliseconds()));
    const deadline_ms = start_ms + @as(i64, wait_ms);

    while (true) {
        const resp_len = lib.services.Control.sendControlCommand(allocator, "RECV", &resp_buf) catch |err| {
            try writeFormatted(stderr, "error: failed to communicate with meshguard daemon: {s}\n", .{@errorName(err)});
            std.process.exit(1);
        };

        const resp = resp_buf[0..resp_len];
        if (std.mem.indexOf(u8, resp, "\"empty\":true") == null) {
            if (findJsonStringField(resp, "error")) |err_desc| {
                try writeFormatted(stderr, "error: {s}\n", .{err_desc});
                std.process.exit(1);
            }

            const sender = findJsonStringField(resp, "sender") orelse "unknown";
            const data_raw = findJsonStringField(resp, "data") orelse "";

            var unescaped: [2048]u8 = undefined;
            const len = unescapeJsonString(data_raw, &unescaped);

            try writeFormatted(stdout, "From: {s}\nPayload:\n{s}\n", .{ sender, unescaped[0..len] });
            return;
        }

        const now_ms = @as(i64, @intCast(std.Io.Timestamp.now(zio(), .real).toMilliseconds()));
        if (now_ms >= deadline_ms) break;
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(100 * std.time.ns_per_ms), .awake) catch {};
    }

    try stdout.writeStreamingAll(zio(), "(no messages)\n");
}

fn cmdInvite(allocator: std.mem.Allocator, args: []const [:0]const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    var label: []const u8 = "agent";
    var seed: []const u8 = "";

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--name") and i + 1 < args.len) {
            i += 1;
            label = args[i];
        } else if (std.mem.eql(u8, args[i], "--seed") and i + 1 < args.len) {
            i += 1;
            seed = args[i];
        }
    }

    if (seed.len == 0) {
        try stderr.writeStreamingAll(zio(), "error: invite requires --seed <host:port>\n");
        try stderr.writeStreamingAll(zio(), "  usage: meshguard invite --seed <host:port> [--name <label>]\n");
        try stderr.writeStreamingAll(zio(), "  the seed is the public address of a reachable MeshGuard node or relay\n");
        std.process.exit(1);
    }

    const config_dir = try lib.config.Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    const kp = Identity.load(allocator, config_dir) catch |err| {
        try writeFormatted(stderr, "error: failed to load identity: {s}\n", .{@errorName(err)});
        try stderr.writeStreamingAll(zio(), "  hint: run 'meshguard keygen' first\n");
        std.process.exit(1);
    };

    const host_ed_pub = kp.public_key.toBytes();
    const host_ed_hex = std.fmt.bytesToHex(host_ed_pub, .lower);

    // Derive X25519 WG public key
    const sk_bytes = kp.secret_key.seed();
    var hash: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(&sk_bytes, &hash, .{});
    var wg_private_key: [32]u8 = hash[0..32].*;
    wg_private_key[0] &= 248;
    wg_private_key[31] &= 127;
    wg_private_key[31] |= 64;
    const wg_public_key = std.crypto.dh.X25519.recoverPublicKey(wg_private_key);
    const host_wg_hex = std.fmt.bytesToHex(wg_public_key, .lower);

    var json_buf: [1024]u8 = undefined;
    var json_pos: usize = 0;
    const pre = std.fmt.bufPrint(&json_buf, "{{\"host\":\"{s}\",\"wg\":\"{s}\",\"seed\":\"", .{ &host_ed_hex, &host_wg_hex }) catch unreachable;
    json_pos += pre.len;
    _ = appendJsonEscaped(&json_buf, &json_pos, seed);
    const mid = "\",\"name\":\"";
    @memcpy(json_buf[json_pos..][0..mid.len], mid);
    json_pos += mid.len;
    _ = appendJsonEscaped(&json_buf, &json_pos, label);
    const post = "\"}\n";
    @memcpy(json_buf[json_pos..][0..post.len], post);
    json_pos += post.len;

    const json_str = json_buf[0..json_pos];

    var token_buf: [2048]u8 = undefined;
    const token_b64 = std.base64.url_safe_no_pad.Encoder.encode(&token_buf, json_str);

    try stdout.writeStreamingAll(zio(), "\n================================================================\n");
    try stdout.writeStreamingAll(zio(), "  MeshGuard Agent Invite Link\n");
    try stdout.writeStreamingAll(zio(), "================================================================\n\n");
    try writeFormatted(stdout, "Target Agent Label: {s}\n", .{label});
    try writeFormatted(stdout, "Public Seed:        {s}\n", .{seed});
    try writeFormatted(stdout, "Host Identity:      {s}\n\n", .{&host_ed_hex});
    try writeFormatted(stdout, "Invite Token:\n  mgjoin://{s}\n\n", .{token_b64});
    try stdout.writeStreamingAll(zio(), "Share this one-liner with any remote agent:\n\n");
    try writeFormatted(stdout, "  curl -fsSL https://raw.githubusercontent.com/igorls/meshguard/main/dist/agent-join.sh | bash -s -- {s}\n\n", .{token_b64});
    try stdout.writeStreamingAll(zio(), "Or if meshguard is already installed locally/remotely:\n");
    try writeFormatted(stdout, "  meshguard join {s}\n", .{token_b64});
    try stdout.writeStreamingAll(zio(), "================================================================\n\n");
}

fn isPrintableAscii(text: []const u8) bool {
    for (text) |c| {
        if (c < 0x20 or c > 0x7e) return false;
    }
    return true;
}

fn cmdJoin(allocator: std.mem.Allocator, exe_path: []const u8, token_arg: []const u8) !void {
    const stdout = getStdOut();
    const stderr = getStdErr();

    var raw_token = token_arg;
    if (std.mem.startsWith(u8, raw_token, "mgjoin://")) {
        raw_token = raw_token["mgjoin://".len..];
    }

    var json_buf: [2048]u8 = undefined;
    var json_len: usize = 0;
    var decoded = false;

    if (std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(raw_token)) |sz| {
        if (sz <= json_buf.len) {
            if (std.base64.url_safe_no_pad.Decoder.decode(json_buf[0..sz], raw_token)) |_| {
                json_len = sz;
                decoded = true;
            } else |_| {}
        }
    } else |_| {}

    if (!decoded) {
        if (std.base64.standard.Decoder.calcSizeForSlice(raw_token)) |sz| {
            if (sz <= json_buf.len) {
                if (std.base64.standard.Decoder.decode(json_buf[0..sz], raw_token)) |_| {
                    json_len = sz;
                    decoded = true;
                } else |_| {}
            }
        } else |_| {}
    }

    if (!decoded) {
        if (std.base64.url_safe.Decoder.calcSizeForSlice(raw_token)) |sz| {
            if (sz <= json_buf.len) {
                if (std.base64.url_safe.Decoder.decode(json_buf[0..sz], raw_token)) |_| {
                    json_len = sz;
                    decoded = true;
                } else |_| {}
            }
        } else |_| {}
    }

    if (!decoded) {
        try stderr.writeStreamingAll(zio(), "error: invalid base64 invite token\n");
        std.process.exit(1);
    }

    const json = json_buf[0..json_len];

    const host_hex = findJsonStringField(json, "host") orelse {
        try stderr.writeStreamingAll(zio(), "error: invite token missing 'host'\n");
        std.process.exit(1);
    };
    // The host key decides whose commands the agent loop executes: refuse a token
    // whose key does not parse instead of falling back to "any sender".
    const host_pub = parsePubkey(host_hex) orelse {
        try stderr.writeStreamingAll(zio(), "error: invite token has an invalid host public key\n");
        std.process.exit(1);
    };
    const seed = findJsonStringField(json, "seed") orelse "";
    if (seed.len == 0) {
        try stderr.writeStreamingAll(zio(), "error: invite token has no seed address\n");
        try stderr.writeStreamingAll(zio(), "  hint: ask the host for a new token made with 'meshguard invite --seed <host:port>'\n");
        std.process.exit(1);
    }
    const requested_name = findJsonStringField(json, "name") orelse "agent";
    // The label is host-chosen text: keep it short and printable before it is
    // displayed or embedded in the greeting.
    const name: []const u8 = if (requested_name.len > 0 and requested_name.len <= 64 and isPrintableAscii(requested_name)) requested_name else "agent";

    try stdout.writeStreamingAll(zio(), "\n[join] Decoded invite token:\n");
    try writeFormatted(stdout, "  Session name:  {s}\n", .{name});
    try writeFormatted(stdout, "  Host pubkey:   {s}\n", .{host_hex});
    try writeFormatted(stdout, "  Seed address:  {s}\n", .{seed});

    // Ensure local identity exists
    const config_dir = try lib.config.Config.ensureConfigDir(allocator);
    defer allocator.free(config_dir);

    if (Identity.load(allocator, config_dir)) |_| {} else |_| {
        try stdout.writeStreamingAll(zio(), "[join] Generating local identity keypair for this agent...\n");
        const new_kp = Identity.generate();
        Identity.save(allocator, config_dir, new_kp) catch |err| {
            try writeFormatted(stderr, "warning: could not save identity: {s}\n", .{@errorName(err)});
        };
    }

    // Resolve exact executable path
    const self_exe = std.process.executablePathAlloc(zio(), allocator) catch exe_path;
    defer if (!std.mem.eql(u8, self_exe, exe_path)) allocator.free(self_exe);

    // Check if daemon is running
    var resp_buf: [2048]u8 = undefined;
    var daemon_ready = false;
    if (lib.services.Control.sendControlCommand(allocator, "STATUS", &resp_buf)) |len| {
        if (std.mem.indexOf(u8, resp_buf[0..len], "\"running\":true") != null) {
            daemon_ready = true;
        }
    } else |_| {}

    if (!daemon_ready) {
        try stdout.writeStreamingAll(zio(), "[join] Daemon not running, starting userspace daemon in background...\n");

        const log_path = std.fs.path.join(allocator, &.{ config_dir, "daemon.log" }) catch null;
        defer if (log_path) |p| allocator.free(p);

        var log_file: ?std.Io.File = null;
        if (log_path) |p| {
            log_file = std.Io.Dir.createFileAbsolute(zio(), p, .{ .truncate = true }) catch null;
        }

        var child_proc = spawnChild(.{
            .argv = &.{
                self_exe,
                "up",
                "--no-tun",
                "--seed",
                seed,
                "--open",
            },
            .stdout = if (log_file) |f| .{ .file = f } else .ignore,
            .stderr = if (log_file) |f| .{ .file = f } else .ignore,
        }) catch |err| {
            if (log_file) |f| f.close(zio());
            try writeFormatted(stderr, "error: failed to start daemon: {s}\n", .{@errorName(err)});
            std.process.exit(1);
        };

        // Close parent write handle to log file so child flushes cleanly
        if (log_file) |f| f.close(zio());

        // Wait for daemon to respond on control socket (up to 20 seconds: 100 attempts * 200ms)
        var attempts: usize = 0;
        var child_exited = false;
        while (attempts < 100) : (attempts += 1) {
            std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(200 * std.time.ns_per_ms), .awake) catch {};
            if (lib.services.Control.sendControlCommand(allocator, "STATUS", &resp_buf)) |len| {
                if (std.mem.indexOf(u8, resp_buf[0..len], "\"running\":true") != null) {
                    daemon_ready = true;
                    break;
                }
            } else |_| {}

            if (!isChildStillRunning(&child_proc)) {
                child_exited = true;
                break;
            }
        }

        if (!daemon_ready) {
            if (child_exited) {
                try stderr.writeStreamingAll(zio(), "error: meshguard daemon exited prematurely\n");
            } else {
                try stderr.writeStreamingAll(zio(), "error: timed out waiting for meshguard daemon to start\n");
            }

            // Print daemon.log if available
            if (log_path) |p| {
                if (std.Io.Dir.openFileAbsolute(zio(), p, .{})) |lf| {
                    defer lf.close(zio());
                    var log_read_buf: [4096]u8 = undefined;
                    const bytes_read = readAll(lf, &log_read_buf) catch 0;
                    if (bytes_read > 0) {
                        try writeFormatted(stderr, "\n--- Daemon log ({s}) ---\n", .{p});
                        try stderr.writeStreamingAll(zio(), log_read_buf[0..bytes_read]);
                        try stderr.writeStreamingAll(zio(), "----------------------------------------------------\n");
                    }
                } else |_| {}
            }

            std.process.exit(1);
        }
        try stdout.writeStreamingAll(zio(), "[join] ✓ Daemon started successfully.\n");
    } else {
        try stdout.writeStreamingAll(zio(), "[join] ✓ Using existing running meshguard daemon.\n");
    }

    // Discover host via seed and send greeting
    try stdout.writeStreamingAll(zio(), "[join] Discovering host via seed...\n");

    var send_cmd_buf: [512]u8 = undefined;
    var send_pos: usize = 0;
    const greeting_head = std.fmt.bufPrint(&send_cmd_buf, "SEND {s} {{\"type\":\"agent.joined\",\"name\":\"", .{host_hex}) catch {
        try stderr.writeStreamingAll(zio(), "error: invite token host key is too long\n");
        std.process.exit(1);
    };
    send_pos = greeting_head.len;
    _ = appendJsonEscaped(&send_cmd_buf, &send_pos, name);
    const greeting_tail = "\"}\n";
    if (send_pos + greeting_tail.len > send_cmd_buf.len) {
        try stderr.writeStreamingAll(zio(), "error: invite label does not fit the greeting\n");
        std.process.exit(1);
    }
    @memcpy(send_cmd_buf[send_pos..][0..greeting_tail.len], greeting_tail);
    send_pos += greeting_tail.len;
    const send_cmd = send_cmd_buf[0..send_pos];

    var greeting_sent = false;
    var greet_attempts: usize = 0;
    while (greet_attempts < 30) : (greet_attempts += 1) {
        if (lib.services.Control.sendControlCommand(allocator, send_cmd, &resp_buf)) |len| {
            if (std.mem.indexOf(u8, resp_buf[0..len], "\"ok\":true") != null) {
                greeting_sent = true;
                break;
            }
        } else |_| {}
        std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(500 * std.time.ns_per_ms), .awake) catch {};
    }

    if (greeting_sent) {
        try stdout.writeStreamingAll(zio(), "[join] ✓ Host discovered and 'agent.joined' greeting confirmed!\n");
    } else {
        try stdout.writeStreamingAll(zio(), "[join] (warning: greeting not acknowledged yet; proceeding to agent loop)\n");
    }

    try runAgentLoop(allocator, host_pub);
}

fn cmdAgent(allocator: std.mem.Allocator, args: []const [:0]const u8) !void {
    const stderr = getStdErr();
    var host_filter: ?[32]u8 = null;
    var any_host = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--host") and i + 1 < args.len) {
            i += 1;
            host_filter = parsePubkey(args[i]) orelse {
                try stderr.writeStreamingAll(zio(), "error: invalid host public key\n");
                std.process.exit(1);
            };
        } else if (std.mem.eql(u8, args[i], "--any-host")) {
            any_host = true;
        }
    }

    // Fail closed: without a host filter every admitted peer could run commands here.
    if (host_filter == null and !any_host) {
        try stderr.writeStreamingAll(zio(), "error: 'agent' executes shell commands sent by its host\n");
        try stderr.writeStreamingAll(zio(), "  name the host with --host <pubkey>, or pass --any-host to run commands from every peer the daemon admits\n");
        std.process.exit(1);
    }

    try runAgentLoop(allocator, host_filter);
}

fn runAgentLoop(allocator: std.mem.Allocator, host_filter: ?[32]u8) !void {
    const stdout = getStdOut();
    try stdout.writeStreamingAll(zio(), "\n[agent] Worker loop active, listening for encrypted tasks...\n");
    if (host_filter) |host| {
        const host_hex = std.fmt.bytesToHex(host, .lower);
        try writeFormatted(stdout, "[agent] WARNING: shell commands from host {s} will be executed on this machine as this user.\n", .{&host_hex});
    } else {
        try stdout.writeStreamingAll(zio(), "[agent] WARNING: --any-host: shell commands from EVERY peer the daemon admits will be executed on this machine as this user.\n");
    }
    try stdout.writeStreamingAll(zio(), "[agent] Press Ctrl+C to stop.\n\n");

    var resp_buf: [4096]u8 = undefined;

    while (true) {
        // Poll daemon for message (non-blocking RECV, 200ms sleep)
        const resp_len = lib.services.Control.sendControlCommand(allocator, "RECV", &resp_buf) catch |err| {
            try writeFormatted(stdout, "[agent] Control socket error: {s}. Retrying in 1s...\n", .{@errorName(err)});
            std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(1000 * std.time.ns_per_ms), .awake) catch {};
            continue;
        };

        const resp = resp_buf[0..resp_len];
        if (std.mem.indexOf(u8, resp, "\"empty\":true") != null) {
            std.Io.sleep(zio(), std.Io.Duration.fromNanoseconds(200 * std.time.ns_per_ms), .awake) catch {};
            continue;
        }

        const sender_hex = findJsonStringField(resp, "sender") orelse continue;
        const data_raw = findJsonStringField(resp, "data") orelse continue;

        const sender_pub = parsePubkey(sender_hex) orelse continue;
        if (host_filter) |filter| {
            if (!std.mem.eql(u8, &sender_pub, &filter)) {
                continue; // Ignore messages not from our session host
            }
        }

        var unescaped_buf: [2048]u8 = undefined;
        const unescaped_len = unescapeJsonString(data_raw, &unescaped_buf);
        const payload = unescaped_buf[0..unescaped_len];

        const task_id_raw = findJsonStringField(payload, "id") orelse "task";
        // The id is host-chosen text; bound it so the reply always fits its buffer.
        const task_id = task_id_raw[0..@min(task_id_raw.len, 64)];
        const command = findJsonStringField(payload, "command") orelse {
            if (std.mem.indexOf(u8, payload, "agent.joined") != null) {
                try writeFormatted(stdout, "[agent] Peer {s} joined.\n", .{sender_hex});
            } else {
                try writeFormatted(stdout, "[agent] Received non-command message from {s}: {s}\n", .{ sender_hex, payload });
            }
            continue;
        };

        try writeFormatted(stdout, "[agent] Task received (id={s}): {s}\n", .{ task_id, command });

        var exec_out_buf: [1024]u8 = undefined;
        var exec_err_buf: [512]u8 = undefined;
        const exec_result = executeShellCommand(command, &exec_out_buf, &exec_err_buf);

        try writeFormatted(stdout, "[agent] Completed with exit code {d}. Sending reply...\n", .{exec_result.exit_code});

        // Cap outputs so reply comfortably fits inside MAX_MESSAGE_PAYLOAD (1024 bytes)
        var out_slice = exec_result.stdout;
        var out_truncated = false;
        if (out_slice.len > 550) {
            out_slice = out_slice[0..550];
            out_truncated = true;
        }

        var err_slice = exec_result.stderr;
        var err_truncated = false;
        if (err_slice.len > 180) {
            err_slice = err_slice[0..180];
            err_truncated = true;
        }

        var reply_buf: [lib.services.Control.MAX_MESSAGE_PAYLOAD]u8 = undefined;
        var pos: usize = 0;
        const rep_pre = std.fmt.bufPrint(&reply_buf, "{{\"type\":\"agent.reply\",\"id\":\"{s}\",\"exit_code\":{d},\"stdout\":\"", .{
            task_id,
            exec_result.exit_code,
        }) catch continue;
        pos += rep_pre.len;

        // Leave room for the stderr field and the closing bytes appended below.
        _ = appendJsonEscaped(reply_buf[0 .. reply_buf.len - 256], &pos, out_slice);
        if (out_truncated) {
            const trunc = "...[truncated]";
            if (pos + trunc.len < reply_buf.len - 100) {
                @memcpy(reply_buf[pos..][0..trunc.len], trunc);
                pos += trunc.len;
            }
        }

        const rep_mid = "\",\"stderr\":\"";
        if (pos + rep_mid.len > reply_buf.len) continue;
        @memcpy(reply_buf[pos..][0..rep_mid.len], rep_mid);
        pos += rep_mid.len;

        _ = appendJsonEscaped(reply_buf[0 .. reply_buf.len - 8], &pos, err_slice);
        if (err_truncated) {
            const trunc = "...[truncated]";
            if (pos + trunc.len < reply_buf.len - 50) {
                @memcpy(reply_buf[pos..][0..trunc.len], trunc);
                pos += trunc.len;
            }
        }

        const rep_post = "\"}\n";
        if (pos + rep_post.len > reply_buf.len) continue;
        @memcpy(reply_buf[pos..][0..rep_post.len], rep_post);
        pos += rep_post.len;

        var send_cmd_buf: [lib.services.Control.MAX_MESSAGE_PAYLOAD + 128]u8 = undefined;
        const send_cmd = std.fmt.bufPrint(&send_cmd_buf, "SEND {s} {s}", .{ sender_hex, reply_buf[0..pos] }) catch continue;

        var send_resp: [512]u8 = undefined;
        const resp_n = lib.services.Control.sendControlCommand(allocator, send_cmd, &send_resp) catch |err| {
            try writeFormatted(stdout, "[agent] Failed to send reply to {s}: {s}\n", .{ sender_hex, @errorName(err) });
            continue;
        };

        const resp_slice = send_resp[0..resp_n];
        if (std.mem.indexOf(u8, resp_slice, "\"ok\":true") != null) {
            try writeFormatted(stdout, "[agent] ✓ Reply sent to {s}.\n", .{sender_hex});
        } else {
            if (findJsonStringField(resp_slice, "error")) |err_desc| {
                try writeFormatted(stdout, "[agent] Failed to send reply to {s}: {s}\n", .{ sender_hex, err_desc });
            } else {
                try writeFormatted(stdout, "[agent] Failed to send reply to {s}: {s}\n", .{ sender_hex, resp_slice });
            }
        }
    }
}
