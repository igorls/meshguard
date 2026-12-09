///! GRO/GSO offload support for TUN devices.
///!
///! When TUN is opened with IFF_VNET_HDR, every read/write is prefixed
///! by a 10-byte virtio_net_hdr. This enables GSO (write-side) and GRO
///! (read-side) for massive throughput gains:
///!
///! - Read: kernel may deliver a coalesced "super-packet" (up to 64KB).
///!   We split it into MTU-sized segments for WireGuard encryption.
///! - Write: after decrypting WG packets, we coalesce same-flow TCP
///!   segments into one super-packet with GSO metadata. Kernel segments it.
///!
///! Reference: wireguard-go tun/offload_linux.go
const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

/// virtio_net_hdr — 10 bytes, prepended to every TUN packet when IFF_VNET_HDR is set.
/// Matches the kernel's struct virtio_net_hdr in include/uapi/linux/virtio_net.h.
pub const VirtioNetHdr = extern struct {
    flags: u8 = 0,
    gso_type: u8 = GSO_NONE,
    hdr_len: u16 = 0,
    gso_size: u16 = 0,
    csum_start: u16 = 0,
    csum_offset: u16 = 0,
};

pub const VNET_HDR_LEN: usize = @sizeOf(VirtioNetHdr); // 10

// GSO type constants
pub const GSO_NONE: u8 = 0;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_TCPV6: u8 = 4;
pub const GSO_UDP_L4: u8 = 5;

// TUNSETOFFLOAD flags
pub const TUN_F_CSUM: u32 = 0x01;
pub const TUN_F_TSO4: u32 = 0x02;
pub const TUN_F_TSO6: u32 = 0x04;
pub const TUN_F_USO4: u32 = 0x20;
pub const TUN_F_USO6: u32 = 0x40;

// TUNSETOFFLOAD ioctl number
pub const TUNSETOFFLOAD: u32 = 0x400454d0;

// IP protocol numbers
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

// virtio_net_hdr flags
pub const F_NEEDS_CSUM: u8 = 1;

/// Complete a partial checksum on a packet read from a TUN with IFF_VNET_HDR.
///
/// When the kernel sets F_NEEDS_CSUM, the packet has a partial checksum
/// (pseudo-header seed) at [csum_start + csum_offset]. We compute the full
/// transport checksum so the packet has a valid checksum before encryption
/// (the remote peer will inject the decrypted packet into its network stack).
pub fn completeChecksum(hdr: VirtioNetHdr, pkt: []u8) void {
    if (hdr.flags & F_NEEDS_CSUM == 0) return;

    const csum_start = @as(usize, hdr.csum_start);
    const csum_offset = @as(usize, hdr.csum_offset);
    if (csum_start >= pkt.len or csum_start + csum_offset + 2 > pkt.len) return;

    if (pkt.len < 20) return;
    const ip_version = pkt[0] >> 4;

    var iph_len: usize = undefined;
    var src_addr_off: usize = undefined;
    var addr_pair_len: usize = undefined;
    if (ip_version == 4) {
        iph_len = @as(usize, pkt[0] & 0x0F) * 4;
        if (iph_len < 20 or iph_len > pkt.len) return;
        src_addr_off = 12;
        addr_pair_len = 8;
    } else if (ip_version == 6) {
        if (pkt.len < 40) return;
        iph_len = 40;
        src_addr_off = 8;
        addr_pair_len = 32;
    } else {
        return;
    }

    const protocol = if (ip_version == 4) pkt[9] else pkt[6];
    const transport_len_usize = pkt.len - iph_len;
    if (transport_len_usize > std.math.maxInt(u16)) return;
    const transport_len: u16 = @intCast(transport_len_usize);

    // Zero the checksum field before computing
    pkt[csum_start + csum_offset] = 0;
    pkt[csum_start + csum_offset + 1] = 0;

    const pseudo_sum = checksumNoFold(
        pkt[src_addr_off..][0..addr_pair_len],
        @as(u64, protocol) + @as(u64, transport_len),
    );
    const csum = ~inetChecksum(pkt[iph_len..], pseudo_sum);
    std.mem.writeInt(u16, pkt[csum_start + csum_offset ..][0..2], csum, .big);
}

/// Split a GSO super-packet into individual MTU-sized segments.
/// Matches wireguard-go tun/offload_linux.go gsoSplit().
///
/// The input `pkt` is the raw IP packet (no vnet_hdr prefix — already stripped).
/// Uses hdr.csum_start as the transport header offset (reliable, from kernel).
/// For each segment: fixes IP header (total_length, ID, checksum), adjusts
/// TCP seq/flags or UDP length, and computes full transport checksum.
pub fn gsoSplit(
    hdr: VirtioNetHdr,
    pkt: []const u8,
    out_bufs: [][]u8,
    out_sizes: []usize,
    max_segments: usize,
) usize {
    if (hdr.gso_type == GSO_NONE) {
        if (max_segments == 0 or out_bufs.len == 0 or out_sizes.len == 0) return 0;
        // For non-GSO, just handle F_NEEDS_CSUM if set
        if (pkt.len > out_bufs[0].len) return 0;
        @memcpy(out_bufs[0][0..pkt.len], pkt);
        if (hdr.flags & F_NEEDS_CSUM != 0) {
            gsoNoneChecksum(out_bufs[0][0..pkt.len], hdr.csum_start, hdr.csum_offset);
        }
        out_sizes[0] = pkt.len;
        return 1;
    }

    const seg_size = hdr.gso_size;
    if (seg_size == 0 or pkt.len < 20) return 0;

    const ip_version = pkt[0] >> 4;
    if (ip_version != 4 and ip_version != 6) return 0;
    const is_v6 = ip_version == 6;
    const iph_len = @as(usize, hdr.csum_start); // trust virtio_net_hdr, validate bounds
    if (is_v6) {
        if (iph_len < 40 or iph_len > pkt.len) return 0;
    } else {
        if (iph_len < 20 or iph_len > 60 or (iph_len & 3) != 0 or iph_len > pkt.len) return 0;
    }

    // Determine protocol
    const protocol: u8 = if (hdr.gso_type == GSO_TCPV4 or hdr.gso_type == GSO_TCPV6)
        IPPROTO_TCP
    else if (hdr.gso_type == GSO_UDP_L4)
        IPPROTO_UDP
    else
        return 0;

    // Compute transport header length
    var hdr_len: usize = undefined;
    if (protocol == IPPROTO_UDP) {
        hdr_len = iph_len + 8;
    } else {
        // TCP: parse data offset
        if (pkt.len < iph_len + 13) return 0;
        const tcp_data_off = @as(usize, pkt[iph_len + 12] >> 4) * 4;
        if (tcp_data_off < 20 or tcp_data_off > 60) return 0;
        hdr_len = iph_len + tcp_data_off;
    }
    if (pkt.len < hdr_len) return 0;

    const csum_field_off = iph_len + @as(usize, hdr.csum_offset);
    if (csum_field_off + 2 > hdr_len) return 0;

    // Hoist invariant pseudo-header base sum (src_addr + dst_addr + protocol)
    // outside the per-segment loop; only transport_total_len varies per segment.
    const src_addr_off: usize = if (is_v6) 8 else 12;
    const addr_pair_len: usize = if (is_v6) 32 else 8;
    const pseudo_base: u64 = checksumNoFold(pkt[src_addr_off..][0..addr_pair_len], @as(u64, protocol));

    // Hoist invariant IPv4 header checksum base (everything except total_len [2..4],
    // identification [4..6], and header checksum [10..12]) and original IP ID.
    const orig_id: u16 = if (!is_v6) std.mem.readInt(u16, pkt[4..6], .big) else 0;
    const ipv4_base_sum: u64 = if (!is_v6) blk: {
        var s: u64 = @as(u64, std.mem.readInt(u16, pkt[0..2], .big));
        s += @as(u64, std.mem.readInt(u16, pkt[6..8], .big));
        s += @as(u64, std.mem.readInt(u16, pkt[8..10], .big));
        break :blk checksumNoFold(pkt[12..iph_len], s);
    } else 0;

    // Read first TCP seq if TCP
    const first_tcp_seq: u32 = if (protocol == IPPROTO_TCP)
        std.mem.readInt(u32, pkt[iph_len + 4 ..][0..4], .big)
    else
        0;

    const transport_hdr_len = hdr_len - iph_len;
    const seg_usize = @as(usize, seg_size);
    const seg_limit = @min(max_segments, @min(out_bufs.len, out_sizes.len));
    var seg_count: usize = 0;
    var data_offset: usize = hdr_len;

    while (data_offset < pkt.len and seg_count < seg_limit) : (seg_count += 1) {
        var seg_end = data_offset + seg_usize;
        if (seg_end > pkt.len) seg_end = pkt.len;
        const seg_data_len = seg_end - data_offset;
        const total_len = hdr_len + seg_data_len;

        if (total_len > out_bufs[seg_count].len or total_len > std.math.maxInt(u16)) break;

        const out = out_bufs[seg_count];

        // Keep IP header, transport header, and payload copies separate so LLVM
        // emits fixed-width SIMD copies for common 20B/40B/32B headers.
        @memcpy(out[0..iph_len], pkt[0..iph_len]);

        if (!is_v6) {
            // IPv4: update total_length, increment ID, compute header checksum in O(1)
            const total_len_u16: u16 = @intCast(total_len);
            const seg_id: u16 = orig_id +% @as(u16, @intCast(seg_count));
            std.mem.writeInt(u16, out[2..4], total_len_u16, .big);
            if (seg_count > 0) {
                std.mem.writeInt(u16, out[4..6], seg_id, .big);
            }
            const ip_csum = ~foldChecksum(ipv4_base_sum + @as(u64, total_len_u16) + @as(u64, seg_id));
            std.mem.writeInt(u16, out[10..12], ip_csum, .big);
        } else {
            // IPv6: update payload length
            std.mem.writeInt(u16, out[4..6], @intCast(total_len - iph_len), .big);
        }

        // Copy transport header
        @memcpy(out[iph_len..hdr_len], pkt[iph_len..hdr_len]);

        if (protocol == IPPROTO_TCP) {
            // Set TCP sequence number
            const tcp_seq = first_tcp_seq +% @as(u32, seg_size) *% @as(u32, @intCast(seg_count));
            std.mem.writeInt(u32, out[iph_len + 4 ..][0..4], tcp_seq, .big);
            // Clear FIN and PSH on non-final segments
            if (seg_end != pkt.len) {
                out[iph_len + 13] &= ~@as(u8, 0x01 | 0x08); // clear FIN|PSH
            }
        } else {
            // UDP: fix UDP length
            std.mem.writeInt(u16, out[iph_len + 4 ..][0..2], @intCast(seg_data_len + transport_hdr_len), .big);
        }

        // Copy payload segment
        @memcpy(out[hdr_len..][0..seg_data_len], pkt[data_offset..seg_end]);

        // Zero checksum field, then compute transport checksum using hoisted pseudo_base
        out[csum_field_off] = 0;
        out[csum_field_off + 1] = 0;

        const transport_total_len: u16 = @intCast(total_len - iph_len);
        const pseudo_sum = pseudo_base + @as(u64, transport_total_len);
        const transport_csum = ~inetChecksum(out[iph_len..total_len], pseudo_sum);
        std.mem.writeInt(u16, out[csum_field_off..][0..2], transport_csum, .big);

        out_sizes[seg_count] = total_len;
        data_offset += seg_usize;
    }

    return seg_count;
}

/// Build a virtio_net_hdr for writing a coalesced packet to TUN with GSO.
pub fn makeGSOHeader(protocol: u8, is_v6: bool, ip_hdr_len: u16, transport_hdr_len: u16, segment_size: u16) VirtioNetHdr {
    var hdr = VirtioNetHdr{};

    if (protocol == IPPROTO_TCP) {
        hdr.gso_type = if (is_v6) GSO_TCPV6 else GSO_TCPV4;
    } else if (protocol == IPPROTO_UDP) {
        hdr.gso_type = GSO_UDP_L4;
    } else {
        hdr.gso_type = GSO_NONE;
        return hdr;
    }

    hdr.hdr_len = ip_hdr_len + transport_hdr_len;
    hdr.gso_size = segment_size;
    hdr.csum_start = ip_hdr_len;

    if (protocol == IPPROTO_TCP) {
        hdr.csum_offset = 16; // TCP checksum offset within TCP header
    } else {
        hdr.csum_offset = 6; // UDP checksum offset within UDP header
    }

    hdr.flags = 1; // VIRTIO_NET_HDR_F_NEEDS_CSUM

    return hdr;
}

/// Check if two decrypted IP packets can be coalesced (same TCP flow, sequential).
/// Enforces full IP/TCP coalescing invariants (non-fragmented, matching ACK/window/
/// TCP options, non-empty payloads, adjacent sequence numbers, no control flags).
/// Returns the payload size of pkt_b if coalesceable, or 0 if not.
pub fn canCoalesceTCP(pkt_a: []const u8, pkt_b: []const u8) usize {
    if (pkt_a.len < 40 or pkt_b.len < 40) return 0;

    const ver_a = pkt_a[0] >> 4;
    const ver_b = pkt_b[0] >> 4;
    if (ver_a != ver_b) return 0;

    var iph_len_a: usize = undefined;
    var iph_len_b: usize = undefined;
    var proto_a: u8 = undefined;
    var proto_b: u8 = undefined;

    if (ver_a == 4) {
        iph_len_a = @as(usize, pkt_a[0] & 0x0F) * 4;
        iph_len_b = @as(usize, pkt_b[0] & 0x0F) * 4;
        if (iph_len_a < 20 or iph_len_b < 20) return 0;
        proto_a = pkt_a[9];
        proto_b = pkt_b[9];

        // Reject fragmented IPv4 packets (MF=0x20 or non-zero fragment offset)
        // and require matching DF flag (0x40).
        if ((pkt_a[6] & 0x3F) != 0 or pkt_a[7] != 0) return 0;
        if ((pkt_b[6] & 0x3F) != 0 or pkt_b[7] != 0) return 0;
        if ((pkt_a[6] & 0x40) != (pkt_b[6] & 0x40)) return 0;

        // Check same src/dst IP
        if (!std.mem.eql(u8, pkt_a[12..20], pkt_b[12..20])) return 0;
        // Check same TTL, TOS
        if (pkt_a[1] != pkt_b[1]) return 0; // TOS
        if (pkt_a[8] != pkt_b[8]) return 0; // TTL
    } else if (ver_a == 6) {
        if (pkt_a.len < 60 or pkt_b.len < 60) return 0;
        iph_len_a = 40;
        iph_len_b = 40;
        proto_a = pkt_a[6];
        proto_b = pkt_b[6];

        // Check same traffic class (lower 4 bits of byte 0, upper 4 bits of byte 1)
        if ((pkt_a[0] & 0x0F) != (pkt_b[0] & 0x0F)) return 0;
        if ((pkt_a[1] & 0xF0) != (pkt_b[1] & 0xF0)) return 0;
        // Check same src/dst IP (8..40)
        if (!std.mem.eql(u8, pkt_a[8..40], pkt_b[8..40])) return 0;
        // Check same hop limit
        if (pkt_a[7] != pkt_b[7]) return 0;
    } else {
        return 0;
    }

    if (proto_a != IPPROTO_TCP or proto_b != IPPROTO_TCP) return 0;
    if (iph_len_a != iph_len_b) return 0;

    // Check TCP headers: same src/dst port
    const th_a = iph_len_a;
    const th_b = iph_len_b;
    if (pkt_a.len < th_a + 20 or pkt_b.len < th_b + 20) return 0;

    // Same ports
    if (!std.mem.eql(u8, pkt_a[th_a..][0..4], pkt_b[th_b..][0..4])) return 0;

    const tcph_len_a = @as(usize, pkt_a[th_a + 12] >> 4) * 4;
    const tcph_len_b = @as(usize, pkt_b[th_b + 12] >> 4) * 4;
    if (tcph_len_a < 20 or tcph_len_a != tcph_len_b) return 0;

    if (pkt_a.len < th_a + tcph_len_a or pkt_b.len < th_b + tcph_len_b) return 0;

    // Same ACK number (bytes 8..12) and window size (bytes 14..16)
    if (!std.mem.eql(u8, pkt_a[th_a + 8 ..][0..4], pkt_b[th_b + 8 ..][0..4])) return 0;
    if (!std.mem.eql(u8, pkt_a[th_a + 14 ..][0..2], pkt_b[th_b + 14 ..][0..2])) return 0;

    // Same TCP options (timestamps, SACK, etc.)
    if (tcph_len_a > 20) {
        if (!std.mem.eql(u8, pkt_a[th_a + 20 .. th_a + tcph_len_a], pkt_b[th_b + 20 .. th_b + tcph_len_b])) {
            return 0;
        }
    }

    const payload_a_len = pkt_a.len - th_a - tcph_len_a;
    const payload_b_len = pkt_b.len - th_b - tcph_len_b;
    if (payload_a_len == 0 or payload_b_len == 0) return 0;

    // Check sequence adjacency: seq_b == seq_a + payload_a
    const seq_a = std.mem.readInt(u32, pkt_a[th_a + 4 ..][0..4], .big);
    const seq_b = std.mem.readInt(u32, pkt_b[th_b + 4 ..][0..4], .big);
    if (seq_b != seq_a +% @as(u32, @intCast(payload_a_len))) return 0;

    // PSH on pkt_a means we can't append after it (pkt_b may carry PSH as final segment)
    if (pkt_a[th_a + 13] & 0x08 != 0) return 0;

    // Only ACK (and optional PSH on pkt_b) allowed; reject SYN|FIN|RST|URG|ECE|CWR and NS bit
    const flags_mask: u8 = 0xE7; // CWR(0x80)|ECE(0x40)|URG(0x20)|RST(0x04)|SYN(0x02)|FIN(0x01)
    if (pkt_a[th_a + 13] & flags_mask != 0) return 0;
    if (pkt_b[th_b + 13] & flags_mask != 0) return 0;
    if ((pkt_a[th_a + 12] & 0x01) != (pkt_b[th_b + 12] & 0x01)) return 0; // NS flag

    return payload_b_len;
}

// ── Checksum helpers (matching wireguard-go tun/checksum.go) ──────────

/// Fold a 64-bit ones-complement accumulator down to 16 bits.
pub inline fn foldChecksum(ac_in: u64) u16 {
    var ac = (ac_in & 0xFFFF_FFFF) + (ac_in >> 32);
    ac = (ac & 0xFFFF) + (ac >> 16);
    ac = (ac & 0xFFFF) + (ac >> 16);
    ac = (ac & 0xFFFF) + (ac >> 16);
    return @intCast(ac & 0xFFFF);
}

/// Internet checksum (RFC 1071) with initial accumulator.
/// Returns the uncomplemented ones-complement sum (callers apply `~` for wire checksum).
pub fn inetChecksum(data: []const u8, initial: u64) u16 {
    return foldChecksum(checksumNoFold(data, initial));
}

/// Uncomplemented folded pseudo-header checksum (used for VIRTIO_NET_HDR_F_NEEDS_CSUM
/// partial TCP checksums on coalesced GSO super-packets, where total_len = 0).
pub fn pseudoHeaderChecksumFolded(protocol: u8, src_addr: []const u8, dst_addr: []const u8, total_len: u16) u16 {
    return foldChecksum(pseudoHeaderChecksumNoFold(protocol, src_addr, dst_addr, total_len));
}

/// Accumulate `data` into a big-endian 16-bit ones-complement sum without final
/// complement. Exploits RFC 1071 §2(B) endianness invariance: sums native-endian
/// 32-byte SIMD chunks (`2 × @Vector(4, u32)` widened to `@Vector(4, u64)`) via
/// unaligned vector pointer loads and performs a single fold + byte-swap on
/// little-endian CPUs.
fn checksumNoFold(data: []const u8, initial: u64) u64 {
    const is_le = comptime builtin.target.cpu.arch.endian() == .little;
    var i: usize = 0;
    var sum: u64 = 0;

    // Vectorized 32-byte loop (2x ILP, zero carry-chain stalls).
    // Uses direct `*align(1) const @Vector(4, u32)` loads rather than
    // `@bitCast([16]u8)` (which Zig 0.18 scalarizes into 200+ byte shifts),
    // and wrapping `+%` to avoid per-iteration overflow traps in ReleaseSafe
    // (each u64 lane accumulates u32s and cannot wrap below 128 GiB).
    if (data.len >= 32) {
        var vsum0: @Vector(4, u64) = @splat(0);
        var vsum1: @Vector(4, u64) = @splat(0);
        const vec_end = data.len & ~@as(usize, 31);
        while (i < vec_end) : (i +%= 32) {
            const w0 = @as(*align(1) const @Vector(4, u32), @ptrCast(data.ptr + i)).*;
            const w1 = @as(*align(1) const @Vector(4, u32), @ptrCast(data.ptr + i + 16)).*;
            vsum0 +%= @as(@Vector(4, u64), w0);
            vsum1 +%= @as(@Vector(4, u64), w1);
        }
        const total = vsum0 +% vsum1;
        sum +%= total[0] +% total[1] +% total[2] +% total[3];
    }

    // 16-byte tail
    if (i + 16 <= data.len) {
        const w = @as(*align(1) const @Vector(4, u32), @ptrCast(data.ptr + i)).*;
        const wide: @Vector(4, u64) = w;
        sum +%= wide[0] +% wide[1] +% wide[2] +% wide[3];
        i +%= 16;
    }

    // 8-byte tail
    if (i + 8 <= data.len) {
        const w0 = @as(*align(1) const u32, @ptrCast(data.ptr + i)).*;
        const w1 = @as(*align(1) const u32, @ptrCast(data.ptr + i + 4)).*;
        sum +%= @as(u64, w0) +% @as(u64, w1);
        i +%= 8;
    }

    // 4-byte tail
    if (i + 4 <= data.len) {
        const w = @as(*align(1) const u32, @ptrCast(data.ptr + i)).*;
        sum +%= @as(u64, w);
        i +%= 4;
    }

    // 2-byte tail
    if (i + 2 <= data.len) {
        const w = @as(*align(1) const u16, @ptrCast(data.ptr + i)).*;
        sum +%= @as(u64, w);
        i +%= 2;
    }

    // Odd trailing byte: high byte in big-endian, which is low byte in little-endian
    if (i < data.len) {
        if (comptime is_le) {
            sum +%= @as(u64, data[i]);
        } else {
            sum +%= @as(u64, data[i]) << 8;
        }
    }

    if (comptime is_le) {
        const folded = foldChecksum(sum);
        return initial + @as(u64, @byteSwap(folded));
    } else {
        return initial + sum;
    }
}

/// Pseudo-header checksum for TCP/UDP (no fold).
fn pseudoHeaderChecksumNoFold(protocol: u8, src_addr: []const u8, dst_addr: []const u8, total_len: u16) u64 {
    var sum = checksumNoFold(src_addr, 0);
    sum = checksumNoFold(dst_addr, sum);
    return sum + @as(u64, protocol) + @as(u64, total_len);
}

/// Complete a partial checksum on a non-GSO packet with F_NEEDS_CSUM.
/// Matches wireguard-go's gsoNoneChecksum().
fn gsoNoneChecksum(pkt: []u8, csum_start: u16, csum_offset: u16) void {
    const csum_at = @as(usize, csum_start) + @as(usize, csum_offset);
    if (csum_at + 2 > pkt.len) return;
    if (@as(usize, csum_start) >= pkt.len) return;
    // The initial value is the pseudo-header checksum seed
    const initial: u64 = @as(u64, std.mem.readInt(u16, pkt[csum_at..][0..2], .big));
    pkt[csum_at] = 0;
    pkt[csum_at + 1] = 0;
    const csum = ~inetChecksum(pkt[@as(usize, csum_start)..], initial);
    std.mem.writeInt(u16, pkt[csum_at..][0..2], csum, .big);
}

// ─── Tests ───

fn referenceInetChecksum(data: []const u8, initial: u64) u16 {
    var sum: u64 = initial;
    var i: usize = 0;
    while (i + 1 < data.len) : (i += 2) {
        sum += @as(u64, std.mem.readInt(u16, data[i..][0..2], .big));
    }
    if (i < data.len) {
        sum += @as(u64, data[i]) << 8;
    }
    while (sum > 0xFFFF) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return @intCast(sum & 0xFFFF);
}

test "vectorized inetChecksum matches scalar reference across odd/even/unaligned/large buffers" {
    const alloc = std.testing.allocator;
    const buf = try alloc.alloc(u8, 65543);
    defer alloc.free(buf);

    // Deterministic pseudo-random fill
    var state: u64 = 0x9e3779b97f4a7c15;
    for (buf) |*b| {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        b.* = @truncate(state >> 56);
    }

    const lengths = [_]usize{
        0,   1,   2,    3,    4,    5,    6,     7,     8,  9,
        15,  16,  17,   31,   32,   33,   63,    64,    65, 127,
        128, 129, 1420, 1459, 1500, 4097, 16385, 65535,
    };
    const initials = [_]u64{ 0, 1, 0xFFFF, 0x1234, 0x12345678 };

    // Test every length at multiple unaligned base offsets (0..7)
    for (lengths) |len| {
        for (0..8) |off| {
            const slice = buf[off .. off + len];
            for (initials) |init_val| {
                const expected = referenceInetChecksum(slice, init_val);
                const actual = inetChecksum(slice, init_val);
                try std.testing.expectEqual(expected, actual);
            }
        }
    }

    // Edge patterns: all-zero, all-0xFF, alternating, exact 0xFFFF cancellation
    var zeros: [131]u8 = @splat(0);
    var ones: [131]u8 = @splat(0xFF);
    const exact_ffff = [_]u8{ 0x12, 0x34, 0xED, 0xCB };
    for ([_]usize{ 0, 1, 2, 3, 31, 32, 33, 131 }) |l| {
        try std.testing.expectEqual(referenceInetChecksum(zeros[0..l], 0), inetChecksum(zeros[0..l], 0));
        try std.testing.expectEqual(referenceInetChecksum(ones[0..l], 0), inetChecksum(ones[0..l], 0));
        try std.testing.expectEqual(referenceInetChecksum(ones[0..l], 0xFFFF), inetChecksum(ones[0..l], 0xFFFF));
    }
    try std.testing.expectEqual(referenceInetChecksum(&exact_ffff, 0), inetChecksum(&exact_ffff, 0));
    try std.testing.expectEqual(referenceInetChecksum(&exact_ffff, 0x0001), inetChecksum(&exact_ffff, 0x0001));
}

test "gsoSplit IPv4 TCP produces exact headers, seqs, PSH/FIN flags, and RFC 1071 checksums" {
    const iph_len: usize = 20;
    const tcph_len: usize = 20;
    const hdr_len = iph_len + tcph_len;
    const mss: u16 = 100;
    const payload_len: usize = 257; // 100 + 100 + 57 (odd tail!)

    var super_pkt: [hdr_len + payload_len]u8 = @splat(0);
    // IPv4 header
    super_pkt[0] = 0x45;
    std.mem.writeInt(u16, super_pkt[2..4], @intCast(super_pkt.len), .big);
    std.mem.writeInt(u16, super_pkt[4..6], 0xFFFE, .big); // wraps across 0xFFFF -> 0x0000
    super_pkt[6] = 0x40; // DF
    super_pkt[8] = 64; // TTL
    super_pkt[9] = IPPROTO_TCP;
    super_pkt[12..16].* = .{ 10, 99, 0, 1 };
    super_pkt[16..20].* = .{ 10, 99, 0, 2 };

    // TCP header
    std.mem.writeInt(u16, super_pkt[20..22], 12345, .big);
    std.mem.writeInt(u16, super_pkt[22..24], 5201, .big);
    std.mem.writeInt(u32, super_pkt[24..28], 0xFFFF_FF90, .big); // wraps u32 seq
    std.mem.writeInt(u32, super_pkt[28..32], 1000, .big);
    super_pkt[32] = 0x50; // data offset = 20B
    super_pkt[33] = 0x19; // ACK | PSH | FIN
    std.mem.writeInt(u16, super_pkt[34..36], 65535, .big);

    for (super_pkt[hdr_len..], 0..) |*b, idx| {
        b.* = @truncate((idx *% 37 +% 11) & 0xFF);
    }

    const vhdr = makeGSOHeader(IPPROTO_TCP, false, iph_len, tcph_len, mss);
    var out_storage: [8][256]u8 = undefined;
    var out_slices: [8][]u8 = undefined;
    for (0..8) |i| out_slices[i] = &out_storage[i];
    var out_sizes: [8]usize = undefined;

    const count = gsoSplit(vhdr, &super_pkt, &out_slices, &out_sizes, 8);
    try std.testing.expectEqual(@as(usize, 3), count);
    try std.testing.expectEqual(@as(usize, hdr_len + 100), out_sizes[0]);
    try std.testing.expectEqual(@as(usize, hdr_len + 100), out_sizes[1]);
    try std.testing.expectEqual(@as(usize, hdr_len + 57), out_sizes[2]);

    const expected_ids = [_]u16{ 0xFFFE, 0xFFFF, 0x0000 };
    const expected_flags = [_]u8{ 0x10, 0x10, 0x19 }; // FIN|PSH only on final segment
    var off: usize = hdr_len;
    for (0..3) |s| {
        const seg = out_storage[s][0..out_sizes[s]];
        try std.testing.expectEqual(@as(u16, @intCast(seg.len)), std.mem.readInt(u16, seg[2..4], .big));
        try std.testing.expectEqual(expected_ids[s], std.mem.readInt(u16, seg[4..6], .big));
        // Valid IPv4 header checksum sums to 0xFFFF
        try std.testing.expectEqual(@as(u16, 0xFFFF), referenceInetChecksum(seg[0..iph_len], 0));
        // Sequence number
        const expected_seq: u32 = @as(u32, 0xFFFF_FF90) +% @as(u32, mss) *% @as(u32, @intCast(s));
        try std.testing.expectEqual(expected_seq, std.mem.readInt(u32, seg[24..28], .big));
        try std.testing.expectEqual(expected_flags[s], seg[33]);
        // Payload matches
        const plen = seg.len - hdr_len;
        try std.testing.expectEqualSlices(u8, super_pkt[off .. off + plen], seg[hdr_len..]);
        off += plen;
        // Valid TCP checksum (pseudo + TCP segment sums to 0xFFFF)
        var pseudo: [12]u8 = undefined;
        pseudo[0..8].* = seg[12..20].*;
        pseudo[8] = 0;
        pseudo[9] = IPPROTO_TCP;
        std.mem.writeInt(u16, pseudo[10..12], @intCast(seg.len - iph_len), .big);
        const pseudo_sum = referenceInetChecksum(&pseudo, 0);
        try std.testing.expectEqual(@as(u16, 0xFFFF), referenceInetChecksum(seg[iph_len..], pseudo_sum));
    }
}

test "gsoSplit IPv6 TCP produces exact payload lengths and RFC 1071 checksums" {
    const iph_len: usize = 40;
    const tcph_len: usize = 20;
    const hdr_len = iph_len + tcph_len;
    const mss: u16 = 80;
    const payload_len: usize = 165; // 80 + 80 + 5

    var super_pkt: [hdr_len + payload_len]u8 = @splat(0);
    super_pkt[0] = 0x60; // IPv6
    std.mem.writeInt(u16, super_pkt[4..6], @intCast(tcph_len + payload_len), .big);
    super_pkt[6] = IPPROTO_TCP;
    super_pkt[7] = 64;
    super_pkt[8..24].* = .{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    super_pkt[24..40].* = .{ 0xfd, 0x99, 0x6d, 0x67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    std.mem.writeInt(u16, super_pkt[40..42], 443, .big);
    std.mem.writeInt(u16, super_pkt[42..44], 54321, .big);
    std.mem.writeInt(u32, super_pkt[44..48], 5000, .big);
    super_pkt[52] = 0x50;
    super_pkt[53] = 0x18; // ACK|PSH
    for (super_pkt[hdr_len..], 0..) |*b, idx| b.* = @truncate(idx +% 7);

    const vhdr = makeGSOHeader(IPPROTO_TCP, true, iph_len, tcph_len, mss);
    var out_storage: [4][256]u8 = undefined;
    var out_slices: [4][]u8 = undefined;
    for (0..4) |i| out_slices[i] = &out_storage[i];
    var out_sizes: [4]usize = undefined;

    const count = gsoSplit(vhdr, &super_pkt, &out_slices, &out_sizes, 4);
    try std.testing.expectEqual(@as(usize, 3), count);

    for (0..3) |s| {
        const seg = out_storage[s][0..out_sizes[s]];
        const tlen: u16 = @intCast(seg.len - iph_len);
        try std.testing.expectEqual(tlen, std.mem.readInt(u16, seg[4..6], .big));
        var pseudo: [36]u8 = @splat(0);
        pseudo[0..32].* = seg[8..40].*;
        pseudo[33] = IPPROTO_TCP;
        std.mem.writeInt(u16, pseudo[34..36], tlen, .big);
        const pseudo_sum = referenceInetChecksum(&pseudo, 0);
        try std.testing.expectEqual(@as(u16, 0xFFFF), referenceInetChecksum(seg[iph_len..], pseudo_sum));
    }
}

test "canCoalesceTCP enforces IPv4/TCP invariants and PSH rules" {
    var a: [140]u8 = @splat(0);
    var b: [140]u8 = @splat(0);
    for (&[_]*[140]u8{ &a, &b }) |p| {
        p[0] = 0x45;
        std.mem.writeInt(u16, p[2..4], 140, .big);
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].* = .{ 10, 99, 0, 1 };
        p[16..20].* = .{ 10, 99, 0, 2 };
        std.mem.writeInt(u16, p[20..22], 5000, .big);
        std.mem.writeInt(u16, p[22..24], 5201, .big);
        std.mem.writeInt(u32, p[28..32], 42, .big); // ACK
        p[32] = 0x50; // 20B TCP hdr
        p[33] = 0x10; // ACK
        std.mem.writeInt(u16, p[34..36], 32768, .big); // window
    }
    std.mem.writeInt(u32, a[24..28], 1000, .big);
    std.mem.writeInt(u32, b[24..28], 1100, .big); // 1000 + 100 payload

    try std.testing.expectEqual(@as(usize, 100), canCoalesceTCP(&a, &b));

    // PSH on b is allowed (becomes final segment); PSH on a is rejected
    b[33] = 0x18;
    try std.testing.expectEqual(@as(usize, 100), canCoalesceTCP(&a, &b));
    a[33] = 0x18;
    try std.testing.expectEqual(@as(usize, 0), canCoalesceTCP(&a, &b));
    a[33] = 0x10;
    b[33] = 0x10;

    // Different ACK rejected
    std.mem.writeInt(u32, b[28..32], 43, .big);
    try std.testing.expectEqual(@as(usize, 0), canCoalesceTCP(&a, &b));
    std.mem.writeInt(u32, b[28..32], 42, .big);

    // Different window rejected
    std.mem.writeInt(u16, b[34..36], 16384, .big);
    try std.testing.expectEqual(@as(usize, 0), canCoalesceTCP(&a, &b));
    std.mem.writeInt(u16, b[34..36], 32768, .big);

    // Fragmented IPv4 rejected
    b[6] = 0x20; // MF
    try std.testing.expectEqual(@as(usize, 0), canCoalesceTCP(&a, &b));
    b[6] = 0x40;

    // Malformed IHL < 5 rejected cleanly without panic
    a[0] = 0x42;
    try std.testing.expectEqual(@as(usize, 0), canCoalesceTCP(&a, &b));
}

test "completeChecksum and gsoSplit UDP L4 produce exact RFC 1071 checksums" {
    // 1. completeChecksum on a non-GSO IPv4 UDP packet with F_NEEDS_CSUM
    var udp_pkt: [20 + 8 + 73]u8 = @splat(0);
    udp_pkt[0] = 0x45;
    std.mem.writeInt(u16, udp_pkt[2..4], @intCast(udp_pkt.len), .big);
    udp_pkt[8] = 64;
    udp_pkt[9] = IPPROTO_UDP;
    udp_pkt[12..16].* = .{ 10, 99, 1, 2 };
    udp_pkt[16..20].* = .{ 10, 99, 1, 3 };
    std.mem.writeInt(u16, udp_pkt[20..22], 51821, .big);
    std.mem.writeInt(u16, udp_pkt[22..24], 51821, .big);
    std.mem.writeInt(u16, udp_pkt[24..26], 8 + 73, .big);
    for (udp_pkt[28..], 0..) |*b, i| b.* = @truncate(i *% 19 +% 3);

    completeChecksum(.{
        .flags = F_NEEDS_CSUM,
        .gso_type = GSO_NONE,
        .csum_start = 20,
        .csum_offset = 6,
    }, &udp_pkt);

    var pseudo: [12]u8 = undefined;
    pseudo[0..8].* = udp_pkt[12..20].*;
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_UDP;
    std.mem.writeInt(u16, pseudo[10..12], 8 + 73, .big);
    const pseudo_sum = referenceInetChecksum(&pseudo, 0);
    try std.testing.expectEqual(@as(u16, 0xFFFF), referenceInetChecksum(udp_pkt[20..], pseudo_sum));

    // 2. gsoSplit UDP_L4
    const seg_payload: u16 = 64;
    var gso_udp: [20 + 8 + 141]u8 = @splat(0); // 64 + 64 + 13
    gso_udp[0] = 0x45;
    std.mem.writeInt(u16, gso_udp[2..4], @intCast(gso_udp.len), .big);
    gso_udp[8] = 64;
    gso_udp[9] = IPPROTO_UDP;
    gso_udp[12..16].* = .{ 10, 99, 2, 1 };
    gso_udp[16..20].* = .{ 10, 99, 2, 2 };
    std.mem.writeInt(u16, gso_udp[20..22], 4000, .big);
    std.mem.writeInt(u16, gso_udp[22..24], 5000, .big);
    std.mem.writeInt(u16, gso_udp[24..26], 8 + 141, .big);
    for (gso_udp[28..], 0..) |*b, i| b.* = @truncate(i *% 29 +% 5);

    const vhdr = makeGSOHeader(IPPROTO_UDP, false, 20, 8, seg_payload);
    var out_bufs: [4][256]u8 = undefined;
    var out_slices: [4][]u8 = undefined;
    for (0..4) |i| out_slices[i] = &out_bufs[i];
    var out_sizes: [4]usize = undefined;
    const n = gsoSplit(vhdr, &gso_udp, &out_slices, &out_sizes, 4);
    try std.testing.expectEqual(@as(usize, 3), n);
    try std.testing.expectEqual(@as(usize, 28 + 64), out_sizes[0]);
    try std.testing.expectEqual(@as(usize, 28 + 64), out_sizes[1]);
    try std.testing.expectEqual(@as(usize, 28 + 13), out_sizes[2]);
    for (0..3) |s| {
        const seg = out_bufs[s][0..out_sizes[s]];
        try std.testing.expectEqual(@as(u16, 0xFFFF), referenceInetChecksum(seg[0..20], 0));
        const ulen: u16 = @intCast(seg.len - 20);
        try std.testing.expectEqual(ulen, std.mem.readInt(u16, seg[24..26], .big));
        pseudo[0..8].* = seg[12..20].*;
        pseudo[9] = IPPROTO_UDP;
        std.mem.writeInt(u16, pseudo[10..12], ulen, .big);
        const ps = referenceInetChecksum(&pseudo, 0);
        try std.testing.expectEqual(@as(u16, 0xFFFF), referenceInetChecksum(seg[20..], ps));
    }
}
