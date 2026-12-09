//! meshguard — decentralized WireGuard mesh VPN
//!
//! This is the library root. All modules are re-exported from here
//! so they can be used both by the CLI binary and by embedders.

const builtin = @import("builtin");
const is_linux = builtin.target.os.tag == .linux;
const is_windows = builtin.target.os.tag == .windows;
const is_macos = builtin.target.os.tag == .macos;
const is_ios = builtin.target.os.tag == .ios;
const is_darwin = is_macos or is_ios;
const is_freebsd = builtin.target.os.tag == .freebsd;

pub const identity = struct {
    pub const Keys = @import("identity/keys.zig");
    pub const Trust = @import("identity/trust.zig");
    pub const Org = @import("identity/org.zig");
    pub const Binding = @import("identity/binding.zig");
};

pub const discovery = struct {
    pub const Swim = @import("discovery/swim.zig");
    pub const Membership = @import("discovery/membership.zig");
    pub const Seed = @import("discovery/seed.zig");
    pub const Lan = @import("discovery/lan.zig");
};

pub const relay = struct {
    pub const Core = @import("relay/core.zig");
};

pub const nat = struct {
    pub const Stun = @import("nat/stun.zig");
    pub const Holepunch = @import("nat/holepunch.zig");
    pub const Relay = @import("nat/relay.zig");
    pub const CoordinatedPunch = @import("nat/coordinated_punch.zig");
    pub const UPnP = @import("nat/upnp.zig");
};

pub const wireguard = struct {
    // Linux-only: kernel WireGuard via netlink
    pub const NlSocket = if (is_linux) @import("wireguard/nlsocket.zig") else struct {};
    pub const RtNetlink = if (is_linux) @import("wireguard/rtnetlink.zig") else struct {};
    pub const Netlink = if (is_linux) @import("wireguard/netlink.zig") else struct {};
    pub const Config = if (is_linux) @import("wireguard/wg_config.zig") else struct {};
    pub const Ip = @import("wireguard/ip.zig");
    pub const Crypto = @import("wireguard/crypto.zig");
    pub const Noise = @import("wireguard/noise.zig");
    pub const Tunnel = @import("wireguard/tunnel.zig");
    pub const Device = @import("wireguard/device.zig");
};

pub const protocol = struct {
    pub const Messages = @import("protocol/messages.zig");
    pub const Codec = @import("protocol/codec.zig");
    pub const AppStatus = @import("protocol/app_status.zig");
    pub const AppChannel = @import("protocol/app_channel.zig");
    pub const Transfer = @import("protocol/transfer.zig");
};

pub const net = struct {
    pub const Udp = @import("net/udp.zig");
    // Linux-only: batch I/O and offload optimizations
    pub const BatchUdp = if (is_linux) @import("net/batch_udp.zig") else struct {};
    pub const Offload = if (is_linux) @import("net/offload.zig") else struct {};
    pub const Io = @import("net/io.zig");
    pub const Tun = if (is_linux) @import("net/tun.zig") else if (is_darwin) @import("net/utun.zig") else if (is_freebsd) @import("net/fbsdtun.zig") else struct {};
    pub const Wintun = if (is_windows) @import("net/wintun.zig") else struct {};
    pub const WinCfg = if (is_windows) @import("net/wincfg.zig") else struct {};
    pub const DarwinCfg = if (is_darwin) @import("net/darwincfg.zig") else struct {};
    pub const FreeBsdCfg = if (is_freebsd) @import("net/freebsdcfg.zig") else struct {};
    pub const Dns = @import("net/dns.zig");
    pub const Pipeline = @import("net/pipeline.zig");
    pub const IoUring = if (is_linux) @import("net/io_uring.zig") else struct {};
};

pub const config = @import("config.zig");

pub const services = struct {
    pub const Policy = @import("services/policy.zig");
    pub const Control = @import("services/control.zig");
    pub const Transfers = @import("services/transfers.zig");
};

test {
    // Run all module tests
    @import("std").testing.refAllDecls(@This());
    _ = @import("atomic64.zig");
    _ = wireguard.Tunnel;
    _ = wireguard.Device;
    _ = wireguard.Noise;
    _ = wireguard.Crypto;
    _ = wireguard.Ip;
    _ = discovery.Swim;
    _ = discovery.Seed;
    _ = relay.Core;
    _ = protocol.AppStatus;
    _ = identity.Binding;
    @import("std").testing.refAllDecls(net.Dns);
    @import("std").testing.refAllDecls(nat.Stun);
    // Referencing the namespace structs above does not pull in these files'
    // tests; name them so `zig build test` actually runs them.
    _ = nat.UPnP;
    _ = nat.CoordinatedPunch;
    _ = nat.Holepunch;
    _ = nat.Relay;
    _ = discovery.Membership;
    _ = protocol.Codec;
    _ = protocol.Messages;
    _ = identity.Keys;
    _ = identity.Trust;
    _ = identity.Org;
    _ = config;
    if (is_linux) {
        _ = wireguard.Config;
        _ = wireguard.Netlink;
        _ = wireguard.RtNetlink;
        _ = wireguard.NlSocket;
        _ = net.IoUring;
        _ = net.BatchUdp;
        _ = net.Offload;
    }
    if (is_windows) {
        _ = net.WinCfg;
    }
    // Pure FreeBSD ioctl constant, struct layout, and 4-byte AF framing tests run on all OSes.
    _ = @import("net/fbsdtun.zig");
    _ = services.Policy;
    _ = services.Control;
    _ = protocol.AppChannel;
    _ = protocol.Transfer;
    _ = services.Transfers;
}
