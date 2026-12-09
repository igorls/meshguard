///! WireGuard generic netlink client for meshguard.
///!
///! Communicates with the WireGuard kernel module via NETLINK_GENERIC
///! to set private keys, listen ports, and manage peers.
const std = @import("std");
const linux = std.os.linux;
const nl = @import("nlsocket.zig");

/// WireGuard device configuration.
pub const DeviceConfig = struct {
    ifname: []const u8,
    private_key: [32]u8,
    listen_port: u16,
};

/// WireGuard peer configuration.
pub const PeerConfig = struct {
    public_key: [32]u8,
    endpoint_addr: ?[4]u8 = null,
    endpoint_port: ?u16 = null,
    allowed_ips: []const AllowedIp = &.{},
    persistent_keepalive: u16 = 0,
};

/// An allowed IP entry (IPv4 or IPv6).
pub const AllowedIp = union(enum) {
    v4: struct {
        addr: [4]u8,
        cidr: u8,
    },
    v6: struct {
        addr: [16]u8,
        cidr: u8,
    },

    pub fn ipv4(addr: [4]u8, cidr: u8) AllowedIp {
        return .{ .v4 = .{ .addr = addr, .cidr = cidr } };
    }

    pub fn ipv6(addr: [16]u8, cidr: u8) AllowedIp {
        return .{ .v6 = .{ .addr = addr, .cidr = cidr } };
    }
};

/// Serialize a single `WGPEER_A_ALLOWEDIPS` nested entry at NLA index `idx`.
pub fn putAllowedIp(b: *nl.MessageBuilder, idx: u16, aip: AllowedIp) void {
    const aip_off = b.beginNested(idx);
    switch (aip) {
        .v4 => |v4| {
            b.addAttrU16(@backingInt(nl.WGALLOWEDIP_A.FAMILY), @intCast(linux.AF.INET));
            b.addAttr(@backingInt(nl.WGALLOWEDIP_A.IPADDR), &v4.addr);
            b.addAttr(@backingInt(nl.WGALLOWEDIP_A.CIDR_MASK), &[_]u8{v4.cidr});
        },
        .v6 => |v6| {
            b.addAttrU16(@backingInt(nl.WGALLOWEDIP_A.FAMILY), @intCast(linux.AF.INET6));
            b.addAttr(@backingInt(nl.WGALLOWEDIP_A.IPADDR), &v6.addr);
            b.addAttr(@backingInt(nl.WGALLOWEDIP_A.CIDR_MASK), &[_]u8{v6.cidr});
        },
    }
    b.endNested(aip_off);
}

/// Resolve the WireGuard generic netlink family ID.
/// Returns the family_id needed for subsequent WG commands.
pub fn resolveWireguardFamily() !u16 {
    var sock = try nl.NetlinkSocket.open(linux.NETLINK.GENERIC);
    defer sock.close();

    var b = nl.MessageBuilder.init(
        nl.GENL_ID_CTRL,
        linux.NLM_F_REQUEST,
        sock.nextSeq(),
    );

    // genlmsghdr: CTRL_CMD_GETFAMILY
    b.appendStruct(nl.genlmsghdr, .{
        .cmd = nl.CTRL_CMD_GETFAMILY,
        .version = 1,
    });

    // CTRL_ATTR_FAMILY_NAME = "wireguard"
    b.addAttrStr(@backingInt(nl.CTRL_ATTR.FAMILY_NAME), "wireguard");

    const msg = b.finish();

    var resp_buf: [4096]u8 align(4) = undefined;
    const n = try sock.sendAndRecv(msg, &resp_buf);

    // Parse response to find CTRL_ATTR_FAMILY_ID
    return parseFamilyId(resp_buf[0..n]);
}

/// Set WireGuard device configuration (private key and listen port).
pub fn setDevice(family_id: u16, config: DeviceConfig) !void {
    var sock = try nl.NetlinkSocket.open(linux.NETLINK.GENERIC);
    defer sock.close();

    var b = nl.MessageBuilder.init(
        family_id,
        linux.NLM_F_REQUEST | linux.NLM_F_ACK,
        sock.nextSeq(),
    );

    // genlmsghdr
    b.appendStruct(nl.genlmsghdr, .{
        .cmd = nl.WG_CMD_SET_DEVICE,
        .version = 1,
    });

    // WGDEVICE_A_IFNAME
    b.addAttrStr(@backingInt(nl.WGDEVICE_A.IFNAME), config.ifname);

    // WGDEVICE_A_PRIVATE_KEY (32 bytes)
    b.addAttr(@backingInt(nl.WGDEVICE_A.PRIVATE_KEY), &config.private_key);

    // WGDEVICE_A_LISTEN_PORT (u16)
    b.addAttrU16(@backingInt(nl.WGDEVICE_A.LISTEN_PORT), config.listen_port);

    const msg = b.finish();
    try sock.sendAndAck(msg);
}

/// Build a `WG_CMD_SET_DEVICE` netlink message adding or updating a single peer.
pub fn buildAddPeerMessage(family_id: u16, ifname: []const u8, peer: PeerConfig, seq: u32) nl.MessageBuilder {
    var b = nl.MessageBuilder.init(
        family_id,
        linux.NLM_F_REQUEST | linux.NLM_F_ACK,
        seq,
    );

    b.appendStruct(nl.genlmsghdr, .{
        .cmd = nl.WG_CMD_SET_DEVICE,
        .version = 1,
    });

    b.addAttrStr(@backingInt(nl.WGDEVICE_A.IFNAME), ifname);

    // WGDEVICE_A_PEERS (nested)
    const peers_off = b.beginNested(@backingInt(nl.WGDEVICE_A.PEERS));
    {
        // First (only) peer entry — nested with index 0
        const peer_off = b.beginNested(0);
        {
            // WGPEER_A_PUBLIC_KEY
            b.addAttr(@backingInt(nl.WGPEER_A.PUBLIC_KEY), &peer.public_key);

            // WGPEER_A_FLAGS — replace allowed IPs for this peer
            b.addAttrU32(@backingInt(nl.WGPEER_A.FLAGS), nl.WGPEER_F_REPLACE_ALLOWEDIPS);

            // WGPEER_A_ENDPOINT (sockaddr_in)
            if (peer.endpoint_addr) |addr| {
                if (peer.endpoint_port) |port| {
                    // Build sockaddr_in (16 bytes)
                    var sa: [16]u8 = std.mem.zeroes([16]u8);
                    sa[0] = @intCast(linux.AF.INET); // sin_family (low byte)
                    sa[1] = 0;
                    // sin_port (network byte order)
                    sa[2] = @intCast(port >> 8);
                    sa[3] = @intCast(port & 0xff);
                    // sin_addr
                    sa[4] = addr[0];
                    sa[5] = addr[1];
                    sa[6] = addr[2];
                    sa[7] = addr[3];
                    b.addAttr(@backingInt(nl.WGPEER_A.ENDPOINT), &sa);
                }
            }

            // WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL
            if (peer.persistent_keepalive > 0) {
                b.addAttrU16(@backingInt(nl.WGPEER_A.PERSISTENT_KEEPALIVE_INTERVAL), peer.persistent_keepalive);
            }

            // WGPEER_A_ALLOWEDIPS (nested)
            if (peer.allowed_ips.len > 0) {
                const aips_off = b.beginNested(@backingInt(nl.WGPEER_A.ALLOWEDIPS));
                for (peer.allowed_ips, 0..) |aip, idx| {
                    putAllowedIp(&b, @intCast(idx), aip);
                }
                b.endNested(aips_off);
            }
        }
        b.endNested(peer_off);
    }
    b.endNested(peers_off);

    return b;
}

/// Add a peer to a WireGuard device.
pub fn addPeer(family_id: u16, ifname: []const u8, peer: PeerConfig) !void {
    var sock = try nl.NetlinkSocket.open(linux.NETLINK.GENERIC);
    defer sock.close();

    var b = buildAddPeerMessage(family_id, ifname, peer, sock.nextSeq());
    const msg = b.finish();
    try sock.sendAndAck(msg);
}

/// Remove a peer from a WireGuard device by public key.
pub fn removePeer(family_id: u16, ifname: []const u8, public_key: [32]u8) !void {
    var sock = try nl.NetlinkSocket.open(linux.NETLINK.GENERIC);
    defer sock.close();

    var b = nl.MessageBuilder.init(
        family_id,
        linux.NLM_F_REQUEST | linux.NLM_F_ACK,
        sock.nextSeq(),
    );

    b.appendStruct(nl.genlmsghdr, .{
        .cmd = nl.WG_CMD_SET_DEVICE,
        .version = 1,
    });

    b.addAttrStr(@backingInt(nl.WGDEVICE_A.IFNAME), ifname);

    const peers_off = b.beginNested(@backingInt(nl.WGDEVICE_A.PEERS));
    {
        const peer_off = b.beginNested(0);
        {
            b.addAttr(@backingInt(nl.WGPEER_A.PUBLIC_KEY), &public_key);
            b.addAttrU32(@backingInt(nl.WGPEER_A.FLAGS), nl.WGPEER_F_REMOVE_ME);
        }
        b.endNested(peer_off);
    }
    b.endNested(peers_off);

    const msg = b.finish();
    try sock.sendAndAck(msg);
}

// ─── Device Query (WG_CMD_GET_DEVICE) ───

/// Peer info returned by getDevice.
pub const PeerInfo = struct {
    public_key: [32]u8 = std.mem.zeroes([32]u8),
    endpoint_addr: [4]u8 = .{ 0, 0, 0, 0 },
    endpoint_port: u16 = 0,
    last_handshake_sec: i64 = 0,
    rx_bytes: u64 = 0,
    tx_bytes: u64 = 0,
    allowed_ip: [4]u8 = .{ 0, 0, 0, 0 },
    allowed_cidr: u8 = 0,
    allowed_ip6: [16]u8 = @splat(0),
    allowed_cidr6: u8 = 0,
    keepalive: u16 = 0,
};

/// Device info returned by getDevice.
pub const DeviceInfo = struct {
    public_key: [32]u8 = std.mem.zeroes([32]u8),
    listen_port: u16 = 0,
    peers: [64]PeerInfo = undefined,
    peer_count: usize = 0,
};

/// Query the WireGuard kernel device for current status.
pub fn getDevice(family_id: u16, ifname: []const u8) !DeviceInfo {
    var sock = try nl.NetlinkSocket.open(linux.NETLINK.GENERIC);
    defer sock.close();

    var b = nl.MessageBuilder.init(
        family_id,
        linux.NLM_F_REQUEST | linux.NLM_F_DUMP,
        sock.nextSeq(),
    );

    b.appendStruct(nl.genlmsghdr, .{
        .cmd = nl.WG_CMD_GET_DEVICE,
        .version = 1,
    });

    b.addAttrStr(@backingInt(nl.WGDEVICE_A.IFNAME), ifname);

    const msg = b.finish();

    var resp_buf: [16384]u8 align(4) = undefined;
    const n = try sock.sendAndRecv(msg, &resp_buf);

    return parseDeviceResponse(resp_buf[0..n]);
}

fn parseDeviceResponse(data: []const u8) !DeviceInfo {
    var info = DeviceInfo{};
    @memset(std.mem.asBytes(&info.peers), 0);

    if (data.len < @sizeOf(linux.nlmsghdr)) return info;

    const hdr: *const linux.nlmsghdr = @ptrCast(@alignCast(data[0..@sizeOf(linux.nlmsghdr)]));
    if (hdr.type == .ERROR) return error.NetlinkError;

    // Skip nlmsghdr + genlmsghdr
    const genl_offset = @sizeOf(linux.nlmsghdr) + @sizeOf(nl.genlmsghdr);
    if (data.len < genl_offset) return info;

    // Parse top-level device attributes
    var offset: usize = genl_offset;
    while (offset + @sizeOf(nl.nlattr) <= data.len) {
        const nla: *const nl.nlattr = @ptrCast(@alignCast(data[offset..][0..@sizeOf(nl.nlattr)]));
        if (nla.len < @sizeOf(nl.nlattr)) break;

        const attr_type = nla.type & 0x3FFF;
        const payload_off = offset + @sizeOf(nl.nlattr);
        const payload_len = nla.len - @sizeOf(nl.nlattr);

        if (attr_type == @backingInt(nl.WGDEVICE_A.PUBLIC_KEY)) {
            if (payload_len >= 32 and payload_off + 32 <= data.len) {
                @memcpy(&info.public_key, data[payload_off..][0..32]);
            }
        } else if (attr_type == @backingInt(nl.WGDEVICE_A.LISTEN_PORT)) {
            if (payload_len >= 2 and payload_off + 2 <= data.len) {
                info.listen_port = std.mem.readInt(u16, data[payload_off..][0..2], .little);
            }
        } else if (attr_type == @backingInt(nl.WGDEVICE_A.PEERS)) {
            parsePeers(data, payload_off, offset + nla.len, &info);
        }

        const aligned_len = (nla.len + 3) & ~@as(u16, 3);
        offset += aligned_len;
    }

    return info;
}

fn parsePeers(data: []const u8, start: usize, end: usize, info: *DeviceInfo) void {
    var offset = start;
    while (offset + @sizeOf(nl.nlattr) <= end and offset + @sizeOf(nl.nlattr) <= data.len) {
        const nla: *const nl.nlattr = @ptrCast(@alignCast(data[offset..][0..@sizeOf(nl.nlattr)]));
        if (nla.len < @sizeOf(nl.nlattr)) break;

        const peer_start = offset + @sizeOf(nl.nlattr);
        const peer_end = offset + nla.len;

        if (info.peer_count < info.peers.len) {
            info.peers[info.peer_count] = parseSinglePeer(data, peer_start, peer_end);
            info.peer_count += 1;
        }

        const aligned_len = (nla.len + 3) & ~@as(u16, 3);
        offset += aligned_len;
    }
}

fn parseSinglePeer(data: []const u8, start: usize, end: usize) PeerInfo {
    var peer = PeerInfo{};
    var offset = start;

    while (offset + @sizeOf(nl.nlattr) <= end and offset + @sizeOf(nl.nlattr) <= data.len) {
        const nla: *const nl.nlattr = @ptrCast(@alignCast(data[offset..][0..@sizeOf(nl.nlattr)]));
        if (nla.len < @sizeOf(nl.nlattr)) break;

        const attr_type = nla.type & 0x3FFF;
        const payload_off = offset + @sizeOf(nl.nlattr);
        const payload_len = nla.len - @sizeOf(nl.nlattr);

        if (attr_type == @backingInt(nl.WGPEER_A.PUBLIC_KEY)) {
            if (payload_len >= 32 and payload_off + 32 <= data.len) {
                @memcpy(&peer.public_key, data[payload_off..][0..32]);
            }
        } else if (attr_type == @backingInt(nl.WGPEER_A.ENDPOINT)) {
            if (payload_len >= 8 and payload_off + 8 <= data.len) {
                peer.endpoint_port = std.mem.readInt(u16, data[payload_off + 2 ..][0..2], .big);
                @memcpy(&peer.endpoint_addr, data[payload_off + 4 ..][0..4]);
            }
        } else if (attr_type == @backingInt(nl.WGPEER_A.LAST_HANDSHAKE_TIME)) {
            if (payload_len >= 8 and payload_off + 8 <= data.len) {
                peer.last_handshake_sec = std.mem.readInt(i64, data[payload_off..][0..8], .little);
            }
        } else if (attr_type == @backingInt(nl.WGPEER_A.RX_BYTES)) {
            if (payload_len >= 8 and payload_off + 8 <= data.len) {
                peer.rx_bytes = std.mem.readInt(u64, data[payload_off..][0..8], .little);
            }
        } else if (attr_type == @backingInt(nl.WGPEER_A.TX_BYTES)) {
            if (payload_len >= 8 and payload_off + 8 <= data.len) {
                peer.tx_bytes = std.mem.readInt(u64, data[payload_off..][0..8], .little);
            }
        } else if (attr_type == @backingInt(nl.WGPEER_A.PERSISTENT_KEEPALIVE_INTERVAL)) {
            if (payload_len >= 2 and payload_off + 2 <= data.len) {
                peer.keepalive = std.mem.readInt(u16, data[payload_off..][0..2], .little);
            }
        } else if (attr_type == @backingInt(nl.WGPEER_A.ALLOWEDIPS)) {
            parseAllowedIps(data, payload_off, offset + nla.len, &peer);
        }

        const aligned_len = (nla.len + 3) & ~@as(u16, 3);
        offset += aligned_len;
    }

    return peer;
}

fn parseAllowedIps(data: []const u8, start: usize, end: usize, peer: *PeerInfo) void {
    var offset = start;
    while (offset + @sizeOf(nl.nlattr) <= end and offset + @sizeOf(nl.nlattr) <= data.len) {
        const nla: *const nl.nlattr = @ptrCast(@alignCast(data[offset..][0..@sizeOf(nl.nlattr)]));
        if (nla.len < @sizeOf(nl.nlattr)) break;

        const aip_start = offset + @sizeOf(nl.nlattr);
        const aip_end = @min(offset + nla.len, end);
        var aip_off = aip_start;

        var family: u16 = 0;
        var ip4: ?[4]u8 = null;
        var ip6: ?[16]u8 = null;
        var cidr: u8 = 0;

        while (aip_off + @sizeOf(nl.nlattr) <= aip_end and aip_off + @sizeOf(nl.nlattr) <= data.len) {
            const a: *const nl.nlattr = @ptrCast(@alignCast(data[aip_off..][0..@sizeOf(nl.nlattr)]));
            if (a.len < @sizeOf(nl.nlattr)) break;

            const a_type = a.type & 0x3FFF;
            const a_payload = aip_off + @sizeOf(nl.nlattr);
            const a_payload_len = a.len - @sizeOf(nl.nlattr);

            if (a_type == @backingInt(nl.WGALLOWEDIP_A.FAMILY)) {
                if (a_payload_len >= 2 and a_payload + 2 <= data.len) {
                    family = std.mem.readInt(u16, data[a_payload..][0..2], .little);
                }
            } else if (a_type == @backingInt(nl.WGALLOWEDIP_A.IPADDR)) {
                if (a_payload_len == 4 and a_payload + 4 <= data.len) {
                    ip4 = data[a_payload..][0..4].*;
                } else if (a_payload_len == 16 and a_payload + 16 <= data.len) {
                    ip6 = data[a_payload..][0..16].*;
                }
            } else if (a_type == @backingInt(nl.WGALLOWEDIP_A.CIDR_MASK)) {
                if (a_payload_len >= 1 and a_payload < data.len) {
                    cidr = data[a_payload];
                }
            }

            const aligned_len = (a.len + 3) & ~@as(u16, 3);
            aip_off += aligned_len;
        }

        if (family == linux.AF.INET or (family == 0 and ip4 != null)) {
            if (ip4) |v4| {
                if (peer.allowed_cidr == 0 and std.mem.allEqual(u8, &peer.allowed_ip, 0)) {
                    peer.allowed_ip = v4;
                    peer.allowed_cidr = cidr;
                }
            }
        } else if (family == linux.AF.INET6 or (family == 0 and ip6 != null)) {
            if (ip6) |v6| {
                if (peer.allowed_cidr6 == 0 and std.mem.allEqual(u8, &peer.allowed_ip6, 0)) {
                    peer.allowed_ip6 = v6;
                    peer.allowed_cidr6 = cidr;
                }
            }
        }

        const aligned_len = (nla.len + 3) & ~@as(u16, 3);
        offset += aligned_len;
    }
}

// ─── Internal helpers ───

fn parseFamilyId(data: []const u8) !u16 {
    const hdr_size = @sizeOf(linux.nlmsghdr);
    if (data.len < hdr_size) return error.UnexpectedResponse;

    const hdr: *const linux.nlmsghdr = @ptrCast(@alignCast(data[0..hdr_size]));
    if (hdr.type == .ERROR) return error.FamilyNotFound;

    // Skip nlmsghdr + genlmsghdr
    const genl_offset = hdr_size + @sizeOf(nl.genlmsghdr);
    if (data.len < genl_offset) return error.UnexpectedResponse;

    // Parse NLA attributes
    var offset: usize = genl_offset;
    while (offset + @sizeOf(nl.nlattr) <= data.len) {
        const nla: *const nl.nlattr = @ptrCast(@alignCast(data[offset..][0..@sizeOf(nl.nlattr)]));
        if (nla.len < @sizeOf(nl.nlattr)) break;

        const attr_type = nla.type & 0x3fff; // Strip NLA_F_NESTED flag
        const payload_offset = offset + @sizeOf(nl.nlattr);

        if (attr_type == @backingInt(nl.CTRL_ATTR.FAMILY_ID)) {
            if (payload_offset + 2 <= data.len) {
                const id_bytes = data[payload_offset..][0..2];
                return std.mem.readInt(u16, id_bytes, .little);
            }
        }

        // Advance to next NLA (aligned)
        const aligned_len = (nla.len + 3) & ~@as(u16, 3);
        offset += aligned_len;
    }

    return error.FamilyNotFound;
}

// ─── Tests ───

test "P0-3 putAllowedIp serializes IPv4 /32 and IPv6 /128 netlink attributes accurately" {
    const NLA_F_NESTED: u16 = 1 << 15;
    const ip4 = [4]u8{ 10, 99, 12, 34 };
    const ip6 = [16]u8{ 0xfd, 0x99, 0x6d, 0x67, 0x00, 0x00, 0x00, 0x00, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89 };

    var b = nl.MessageBuilder.init(0x20, linux.NLM_F_REQUEST, 7);
    const aips_off = b.beginNested(@backingInt(nl.WGPEER_A.ALLOWEDIPS));
    putAllowedIp(&b, 0, AllowedIp.ipv4(ip4, 32));
    putAllowedIp(&b, 1, AllowedIp.ipv6(ip6, 128));
    b.endNested(aips_off);

    const msg = b.finish();
    var off: usize = @sizeOf(linux.nlmsghdr);

    // Outer WGPEER_A_ALLOWEDIPS container
    const outer: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@backingInt(nl.WGPEER_A.ALLOWEDIPS) | NLA_F_NESTED, outer.type);
    // 4B outer header + 28B IPv4 entry + 40B IPv6 entry = 72B
    try std.testing.expectEqual(@as(u16, 4 + 28 + 40), outer.len);
    off += @sizeOf(nl.nlattr);

    // Entry 0: IPv4 /32 (4B hdr + 8B FAMILY + 8B IPADDR + 8B CIDR_MASK = 28B)
    const e0: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@as(u16, 0) | NLA_F_NESTED, e0.type);
    try std.testing.expectEqual(@as(u16, 28), e0.len);
    off += @sizeOf(nl.nlattr);

    // FAMILY = AF_INET (2)
    const f4: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@backingInt(nl.WGALLOWEDIP_A.FAMILY), f4.type);
    try std.testing.expectEqual(@as(u16, 6), f4.len);
    try std.testing.expectEqual(@as(u16, linux.AF.INET), std.mem.readInt(u16, msg[off + 4 ..][0..2], .little));
    try std.testing.expectEqualSlices(u8, &.{ 0, 0 }, msg[off + 6 ..][0..2]); // alignment padding zeroed
    off += 8;

    // IPADDR = 4 bytes
    const a4: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@backingInt(nl.WGALLOWEDIP_A.IPADDR), a4.type);
    try std.testing.expectEqual(@as(u16, 8), a4.len);
    try std.testing.expectEqualSlices(u8, &ip4, msg[off + 4 ..][0..4]);
    off += 8;

    // CIDR_MASK = 32 (1 byte + 3 bytes padding)
    const c4: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@backingInt(nl.WGALLOWEDIP_A.CIDR_MASK), c4.type);
    try std.testing.expectEqual(@as(u16, 5), c4.len);
    try std.testing.expectEqual(@as(u8, 32), msg[off + 4]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, msg[off + 5 ..][0..3]);
    off += 8;

    // Entry 1: IPv6 /128 (4B hdr + 8B FAMILY + 20B IPADDR + 8B CIDR_MASK = 40B)
    const e1: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@as(u16, 1) | NLA_F_NESTED, e1.type);
    try std.testing.expectEqual(@as(u16, 40), e1.len);
    off += @sizeOf(nl.nlattr);

    // FAMILY = AF_INET6 (10)
    const f6: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@backingInt(nl.WGALLOWEDIP_A.FAMILY), f6.type);
    try std.testing.expectEqual(@as(u16, 6), f6.len);
    try std.testing.expectEqual(@as(u16, linux.AF.INET6), std.mem.readInt(u16, msg[off + 4 ..][0..2], .little));
    try std.testing.expectEqualSlices(u8, &.{ 0, 0 }, msg[off + 6 ..][0..2]);
    off += 8;

    // IPADDR = 16 bytes
    const a6: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@backingInt(nl.WGALLOWEDIP_A.IPADDR), a6.type);
    try std.testing.expectEqual(@as(u16, 20), a6.len);
    try std.testing.expectEqualSlices(u8, &ip6, msg[off + 4 ..][0..16]);
    off += 20;

    // CIDR_MASK = 128 (1 byte + 3 bytes padding)
    const c6: *const nl.nlattr = @ptrCast(@alignCast(msg[off..][0..@sizeOf(nl.nlattr)]));
    try std.testing.expectEqual(@backingInt(nl.WGALLOWEDIP_A.CIDR_MASK), c6.type);
    try std.testing.expectEqual(@as(u16, 5), c6.len);
    try std.testing.expectEqual(@as(u8, 128), msg[off + 4]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, msg[off + 5 ..][0..3]);
    off += 8;

    try std.testing.expectEqual(msg.len, off);
}

test "P0-3 buildAddPeerMessage encodes IPv4 and IPv6 AllowedIps and round-trips through parseDeviceResponse" {
    const pubkey: [32]u8 = @splat(0x5A);
    const ip4 = [4]u8{ 10, 99, 42, 7 };
    const ip6 = [16]u8{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };

    var b = buildAddPeerMessage(0x20, "mg0", .{
        .public_key = pubkey,
        .endpoint_addr = .{ 203, 0, 113, 9 },
        .endpoint_port = 51830,
        .allowed_ips = &.{
            AllowedIp.ipv4(ip4, 32),
            AllowedIp.ipv6(ip6, 128),
        },
        .persistent_keepalive = 25,
    }, 1);
    const msg = b.finish();

    const parsed = try parseDeviceResponse(msg);
    try std.testing.expectEqual(@as(usize, 1), parsed.peer_count);
    const peer = parsed.peers[0];
    try std.testing.expectEqualSlices(u8, &pubkey, &peer.public_key);
    try std.testing.expectEqualSlices(u8, &.{ 203, 0, 113, 9 }, &peer.endpoint_addr);
    try std.testing.expectEqual(@as(u16, 51830), peer.endpoint_port);
    try std.testing.expectEqual(@as(u16, 25), peer.keepalive);
    try std.testing.expectEqualSlices(u8, &ip4, &peer.allowed_ip);
    try std.testing.expectEqual(@as(u8, 32), peer.allowed_cidr);
    try std.testing.expectEqualSlices(u8, &ip6, &peer.allowed_ip6);
    try std.testing.expectEqual(@as(u8, 128), peer.allowed_cidr6);
}
