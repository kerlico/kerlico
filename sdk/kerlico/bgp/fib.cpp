#include "kerlico/bgp/fib.hpp"
#include "kerlico/bgp/transit_pep.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace kerlico::bgp {

namespace {

constexpr uint8_t kProtoIcmpV4 = 1;
constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;
constexpr uint8_t kProtoIcmpV6 = 58;

std::atomic<uint64_t> g_next_fib_router_id{1};

struct TlsFibCacheSlot {
    uint64_t router_id{0};
    uint64_t generation{0};
    uint64_t device_gen{0};
    uint32_t pin_depth{0};
    std::shared_ptr<const FibSnapshot> snapshot;
    std::shared_ptr<const void> devices;
};

thread_local std::array<TlsFibCacheSlot, 16> g_tls_fib_cache{};

class SpinLockGuard {
public:
    explicit SpinLockGuard(std::atomic_flag& flag) noexcept : flag_(flag) {
        while (flag_.test_and_set(std::memory_order_acquire)) {
        }
    }
    ~SpinLockGuard() { flag_.clear(std::memory_order_release); }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;

private:
    std::atomic_flag& flag_;
};

uint64_t monotonic_now_ns() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t read_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void write_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

void write_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

uint32_t ones_complement_sum_be(const uint8_t* data, size_t len, uint32_t sum = 0) noexcept {
    size_t i = 0;
    while (i + 1 < len) {
        sum += static_cast<uint32_t>((static_cast<uint16_t>(data[i]) << 8) | data[i + 1]);
        i += 2;
    }
    if (i < len) {
        sum += static_cast<uint32_t>(static_cast<uint16_t>(data[i]) << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return sum;
}

uint16_t finalize_checksum(uint32_t sum) noexcept {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

uint16_t compute_icmpv6_checksum(const ip_stack::IpAddr& src,
                                 const ip_stack::IpAddr& dst,
                                 const uint8_t* icmp6,
                                 size_t icmp6_len) noexcept {
    uint32_t sum = 0;
    sum = ones_complement_sum_be(src.bytes.data(), 16, sum);
    sum = ones_complement_sum_be(dst.bytes.data(), 16, sum);
    const uint32_t len32 = static_cast<uint32_t>(icmp6_len);
    sum += (len32 >> 16) & 0xFFFFu;
    sum += len32 & 0xFFFFu;
    sum += static_cast<uint32_t>(kProtoIcmpV6);
    sum = ones_complement_sum_be(icmp6, icmp6_len, sum);
    return finalize_checksum(sum);
}

uint64_t fnv1a_mix(uint64_t h, const uint8_t* bytes, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) {
        h ^= static_cast<uint64_t>(bytes[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t fnv1a_u32(uint64_t h, uint32_t v) noexcept {
    uint8_t b[4] = {
        static_cast<uint8_t>((v >> 24) & 0xFFu),
        static_cast<uint8_t>((v >> 16) & 0xFFu),
        static_cast<uint8_t>((v >> 8) & 0xFFu),
        static_cast<uint8_t>(v & 0xFFu),
    };
    return fnv1a_mix(h, b, 4);
}

uint32_t finalize_flow_hash(uint64_t h) noexcept {
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    uint32_t out = static_cast<uint32_t>(h ^ (h >> 32));
    return out == 0 ? 1u : out;
}

uint64_t avalanche64(uint64_t h) noexcept {
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h;
}

uint64_t compute_ecmp_leg_seed(std::string_view name) noexcept {
    const uint64_t fnv = fnv1a_mix(14695981039346656037ULL,
                                   reinterpret_cast<const uint8_t*>(name.data()),
                                   name.size());
    return avalanche64(fnv ^ 0xA5A5F0F05A5A0F0FULL);
}

PeerLink* select_live_ecmp_peer_link(const FibRouteEntry& route, uint32_t flow_hash) noexcept {
    auto is_leg_live = [](const std::shared_ptr<PeerLink>& link,
                          const std::shared_ptr<std::atomic<bool>>& retired) noexcept -> bool {
        if (!link) return false;
        if (retired && retired->load(std::memory_order_acquire)) return false;
        return link->fast_data_ready();
    };

    if (route.ecmp_legs.size() <= 1) {
        if (!route.ecmp_legs.empty()) {
            const auto& leg = route.ecmp_legs.front();
            return is_leg_live(leg.peer_link, leg.link_retired) ? leg.peer_link.get() : nullptr;
        }
        return is_leg_live(route.peer_link, route.link_retired) ? route.peer_link.get() : nullptr;
    }

    const uint64_t mixed_flow = static_cast<uint64_t>(flow_hash) * 0x9E3779B97F4A7C15ULL;
    PeerLink* best_uncongested = nullptr;
    uint64_t best_uncongested_score = 0;
    PeerLink* best_any_live = nullptr;
    uint64_t best_any_score = 0;

    for (const auto& leg : route.ecmp_legs) {
        if (!is_leg_live(leg.peer_link, leg.link_retired)) continue;
        const bool congested = leg.peer_link->fast_congested();
        const uint64_t score = avalanche64(mixed_flow ^ leg.hash_seed);
        if (best_any_live == nullptr || score > best_any_score) {
            best_any_live = leg.peer_link.get();
            best_any_score = score;
        }
        if (!congested && (best_uncongested == nullptr || score > best_uncongested_score)) {
            best_uncongested = leg.peer_link.get();
            best_uncongested_score = score;
        }
    }
    return best_uncongested != nullptr ? best_uncongested : best_any_live;
}

struct Ipv6HeaderWalkResult {
    bool valid{false};
    bool is_fragmented{false};
    bool is_non_initial_fragment{false};
    bool upper_confirmed_non_icmpv6_error{false};
    uint32_t frag_id{0};
    uint8_t frag_proto{0};
    uint8_t upper_proto{0};
    size_t upper_offset{40};
};

bool is_confirmed_non_icmpv6_upper_proto(uint8_t proto) noexcept {
    switch (proto) {
        case kProtoIcmpV4:
        case 4:    // IPv4-in-IPv6
        case kProtoTcp:
        case kProtoUdp:
        case 41:   // IPv6-in-IPv6
        case 47:   // GRE
        case 59:   // No Next Header (RFC 8200 §4.7)
        case 115:  // L2TP
        case 132:  // SCTP
        case 136:  // UDPLite
            return true;
        default:
            return false;
    }
}

Ipv6HeaderWalkResult walk_ipv6_extension_headers(std::span<const uint8_t> pkt) noexcept {
    Ipv6HeaderWalkResult res;
    if (pkt.size() < 40) return res;
    const size_t total = 40 + static_cast<size_t>(read_be16(pkt.data() + 4));
    if (total > pkt.size()) return res;

    uint8_t next_hdr = pkt[6];
    size_t offset = 40;
    while (offset <= total) {
        // RFC 8200 / RFC 7045 standard variable-length IPv6 extension headers:
        // Hop-by-Hop (0), Routing (43), Destination Options (60),
        // Mobility (135), HIP (139), Shim6 (140).
        if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60 ||
            next_hdr == 135 || next_hdr == 139 || next_hdr == 140) {
            if (offset + 8 > total) return res;
            const size_t ext_len = (static_cast<size_t>(pkt[offset + 1]) + 1) * 8;
            if (offset + ext_len > total) return res;
            next_hdr = pkt[offset];
            offset += ext_len;
        } else if (next_hdr == 51) {  // RFC 4302 Authentication Header
            if (offset + 8 > total) return res;
            const size_t ext_len = (static_cast<size_t>(pkt[offset + 1]) + 2) * 4;
            if (ext_len < 8 || offset + ext_len > total) return res;
            next_hdr = pkt[offset];
            offset += ext_len;
        } else if (next_hdr == 44) {  // RFC 8200 Fragment Header (8 bytes)
            if (offset + 8 > total) return res;
            const uint16_t off_flags = read_be16(pkt.data() + offset + 2);
            if (!res.is_fragmented) {
                res.is_fragmented = true;
                res.frag_id = read_be32(pkt.data() + offset + 4);
                res.frag_proto = pkt[offset];
            }
            next_hdr = pkt[offset];
            offset += 8;
            if ((off_flags & 0xFFF8u) != 0) {
                res.is_non_initial_fragment = true;
                break;
            }
        } else {
            break;
        }
    }

    res.valid = true;
    res.upper_proto = next_hdr;
    res.upper_offset = offset;

    if (!res.is_non_initial_fragment) {
        if (next_hdr == kProtoIcmpV6) {
            if (offset + 2 <= total) {
                const uint8_t icmp6_type = pkt[offset];
                // RFC 4443 §2.1 & §2.4(e): types 0..127 are ICMPv6 errors; type 137 is Redirect.
                res.upper_confirmed_non_icmpv6_error =
                    (icmp6_type >= 128 && icmp6_type != 137);
            }
        } else if (is_confirmed_non_icmpv6_upper_proto(next_hdr)) {
            res.upper_confirmed_non_icmpv6_error = true;
        }
    }
    return res;
}

/// Checks RFC 1812 §4.3.2.7 and RFC 4443 §2.4 ICMP error suppression rules.
bool should_suppress_icmp_error(std::span<const uint8_t> pkt,
                                const ip_stack::IpAddr& src_ip,
                                const ip_stack::IpAddr& dst_ip) noexcept {
    if (!src_ip.valid() || !dst_ip.valid()) return true;
    if (is_unspecified_addr(src_ip) || is_zero_net_v4(src_ip) ||
        is_loopback_addr(src_ip) || is_multicast_or_broadcast_addr(src_ip) ||
        is_reserved_v4(src_ip)) {
        return true;
    }
    if (is_multicast_or_broadcast_addr(dst_ip) || is_loopback_addr(dst_ip) ||
        is_unspecified_addr(dst_ip) || is_zero_net_v4(dst_ip)) {
        return true;
    }

    if (src_ip.is_v4()) {
        if (pkt.size() < 20) return true;
        const size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl > pkt.size()) return true;
        const uint16_t flags_frag = read_be16(pkt.data() + 6);
        // Suppress ICMP errors for non-initial fragments (fragment offset != 0).
        if ((flags_frag & 0x1FFFu) != 0) return true;
        const uint8_t proto = pkt[9];
        if (proto == kProtoIcmpV4) {
            if (ihl + 2 > pkt.size()) return true;
            const uint8_t icmp_type = pkt[ihl];
            // Only ICMPv4 query/informational types may trigger an ICMPv4 error;
            // error and redirect types (3, 4, 5, 11, 12, etc.) must be suppressed.
            const bool is_query = (icmp_type == 0 || icmp_type == 8 ||
                                   (icmp_type >= 13 && icmp_type <= 18));
            if (!is_query) return true;
        }
        return false;
    }

    const auto walk = walk_ipv6_extension_headers(pkt);
    if (!walk.valid || walk.is_non_initial_fragment ||
        !walk.upper_confirmed_non_icmpv6_error) {
        return true;
    }
    return false;
}

inline uint16_t rfc1624_update_u16(uint16_t hc, uint16_t old_val, uint16_t new_val) noexcept {
    uint32_t sum = static_cast<uint32_t>(static_cast<uint16_t>(~hc)) +
                   static_cast<uint32_t>(static_cast<uint16_t>(~old_val)) +
                   static_cast<uint32_t>(new_val);
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

// Clamps the TCP MSS option (Kind 2, Len 4) on non-fragmented IPv4/IPv6 SYN and
// SYN|ACK packets in place when the advertised MSS exceeds the egress path MTU,
// updating the TCP checksum incrementally per RFC 1624. Returns true if modified.
bool clamp_tcp_syn_mss_in_place(uint8_t* pkt, size_t pkt_len, uint16_t egress_mtu) noexcept {
    if (pkt_len < 44 || egress_mtu < 68) return false;
    const uint8_t ver = pkt[0] >> 4;
    size_t l4_off = 0;
    size_t overhead = 0;
    if (ver == 4) {
        const size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl + 24 > pkt_len) return false;
        if (pkt[9] != kProtoTcp) return false;
        if ((read_be16(pkt + 6) & 0x3FFFu) != 0) return false;  // Fragmented IPv4
        l4_off = ihl;
        overhead = ihl + 20;
    } else if (ver == 6) {
        if (pkt_len < 64) return false;
        if (pkt[6] != kProtoTcp) return false;  // Plain IPv6 TCP header
        l4_off = 40;
        overhead = 60;
    } else {
        return false;
    }

    if (egress_mtu <= overhead + 68) return false;
    const uint16_t max_mss = static_cast<uint16_t>(egress_mtu - overhead);

    uint8_t* tcp = pkt + l4_off;
    const uint8_t flags = tcp[13];
    if ((flags & 0x02u) == 0 || (flags & 0x04u) != 0) return false;  // Require SYN, no RST

    const size_t data_off = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4;
    if (data_off < 24 || l4_off + data_off > pkt_len) return false;

    size_t opt_off = 20;
    while (opt_off < data_off) {
        const uint8_t kind = tcp[opt_off];
        if (kind == 0) break;  // EOL
        if (kind == 1) {       // NOP
            ++opt_off;
            continue;
        }
        if (opt_off + 1 >= data_off) break;
        const uint8_t len = tcp[opt_off + 1];
        if (len < 2 || opt_off + len > data_off) break;
        if (kind == 2 && len == 4) {
            const uint16_t old_mss = read_be16(tcp + opt_off + 2);
            if (old_mss <= max_mss) return false;
            uint16_t csum = read_be16(tcp + 16);
            if ((opt_off & 1u) == 0) {
                write_be16(tcp + opt_off + 2, max_mss);
                csum = rfc1624_update_u16(csum, old_mss, max_mss);
            } else {
                // Odd option offset: `opt_off + 2` spans two 16-bit aligned words.
                // Since `data_off` is a multiple of 4 and `opt_off + 4 <= data_off` with
                // odd `opt_off`, `opt_off + 4 < data_off` is guaranteed.
                const uint16_t old_w0 = read_be16(tcp + opt_off + 1);
                const uint16_t old_w1 = read_be16(tcp + opt_off + 3);
                write_be16(tcp + opt_off + 2, max_mss);
                const uint16_t new_w0 = read_be16(tcp + opt_off + 1);
                const uint16_t new_w1 = read_be16(tcp + opt_off + 3);
                csum = rfc1624_update_u16(csum, old_w0, new_w0);
                csum = rfc1624_update_u16(csum, old_w1, new_w1);
            }
            write_be16(tcp + 16, csum);
            return true;
        }
        opt_off += len;
    }
    return false;
}

bool needs_tcp_syn_mss_clamp(std::span<const uint8_t> pkt, uint16_t egress_mtu) noexcept {
    if (pkt.size() < 44 || egress_mtu < 68) return false;
    const uint8_t ver = pkt[0] >> 4;
    size_t l4_off = 0;
    size_t overhead = 0;
    if (ver == 4) {
        const size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl + 24 > pkt.size() || pkt[9] != kProtoTcp) return false;
        if ((read_be16(pkt.data() + 6) & 0x3FFFu) != 0) return false;
        l4_off = ihl;
        overhead = ihl + 20;
    } else if (ver == 6) {
        if (pkt.size() < 64 || pkt[6] != kProtoTcp) return false;
        l4_off = 40;
        overhead = 60;
    } else {
        return false;
    }
    if (egress_mtu <= overhead + 68) return false;
    const uint8_t* tcp = pkt.data() + l4_off;
    const uint8_t flags = tcp[13];
    if ((flags & 0x02u) == 0 || (flags & 0x04u) != 0) return false;
    const size_t data_off = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4;
    if (data_off < 24 || l4_off + data_off > pkt.size()) return false;
    const uint16_t max_mss = static_cast<uint16_t>(egress_mtu - overhead);
    size_t opt_off = 20;
    while (opt_off < data_off) {
        const uint8_t kind = tcp[opt_off];
        if (kind == 0) break;
        if (kind == 1) {
            ++opt_off;
            continue;
        }
        if (opt_off + 1 >= data_off) break;
        const uint8_t len = tcp[opt_off + 1];
        if (len < 2 || opt_off + len > data_off) break;
        if (kind == 2 && len == 4) {
            return read_be16(tcp + opt_off + 2) > max_mss;
        }
        opt_off += len;
    }
    return false;
}

}  // namespace

void PrefixTrie::insert(const ip_stack::IpCidr& raw_cidr, int32_t entry_index) {
    if (!raw_cidr.network.valid()) return;
    if (nodes_.size() < 2) nodes_.resize(2);
    const ip_stack::IpCidr cidr = canonicalize_cidr(raw_cidr);
    const bool is_v4 = cidr.network.is_v4();
    const int max_bits = is_v4 ? 32 : 128;
    const int plen = std::clamp(cidr.prefix, 0, max_bits);
    if (plen == 0) {
        if (is_v4) {
            v4_default_idx_ = entry_index;
        } else {
            v6_default_idx_ = entry_index;
        }
        return;
    }

    auto nibble_at = [](const uint8_t* bytes, int nib_idx) noexcept -> uint8_t {
        const uint8_t b = bytes[static_cast<size_t>(nib_idx >> 1)];
        return (nib_idx & 1) ? static_cast<uint8_t>(b & 0x0Fu) : static_cast<uint8_t>(b >> 4);
    };

    int32_t cur = is_v4 ? 0 : 1;
    const int full_nibbles = (plen - 1) >> 2;
    for (int i = 0; i < full_nibbles; ++i) {
        const uint8_t nib = nibble_at(cidr.network.bytes.data(), i);
        int32_t next = nodes_[static_cast<size_t>(cur)].child[nib];
        if (next < 0) {
            next = static_cast<int32_t>(nodes_.size());
            nodes_.emplace_back();
            nodes_[static_cast<size_t>(cur)].child[nib] = next;
        }
        cur = next;
    }

    const int rem_bits = plen - (full_nibbles << 2);
    const uint32_t mask = (0x0Fu << (4 - rem_bits)) & 0x0Fu;
    const uint32_t base =
        static_cast<uint32_t>(nibble_at(cidr.network.bytes.data(), full_nibbles)) & mask;
    const uint32_t span = 1u << (4 - rem_bits);
    Node& leaf = nodes_[static_cast<size_t>(cur)];
    const uint8_t plen8 = static_cast<uint8_t>(plen);
    for (uint32_t n = base; n < base + span; ++n) {
        if (plen8 >= leaf.match_plen[n]) {
            leaf.match_plen[n] = plen8;
            leaf.match_idx[n] = entry_index;
        }
    }
}

int32_t PrefixTrie::longest_prefix_match(const ip_stack::IpAddr& addr) const noexcept {
    if (!addr.valid() || nodes_.size() < 2) return -1;
    const bool is_v4 = addr.is_v4();
    int32_t best = is_v4 ? v4_default_idx_ : v6_default_idx_;
    int32_t cur = is_v4 ? 0 : 1;
    const size_t nbytes = is_v4 ? 4 : 16;

    for (size_t i = 0; i < nbytes; ++i) {
        const uint8_t byte = addr.bytes[i];
        const uint8_t hi = static_cast<uint8_t>(byte >> 4);
        const Node& n0 = nodes_[static_cast<size_t>(cur)];
        if (n0.match_idx[hi] >= 0) {
            best = n0.match_idx[hi];
        }
        cur = n0.child[hi];
        if (cur < 0) break;

        const uint8_t lo = static_cast<uint8_t>(byte & 0x0Fu);
        const Node& n1 = nodes_[static_cast<size_t>(cur)];
        if (n1.match_idx[lo] >= 0) {
            best = n1.match_idx[lo];
        }
        cur = n1.child[lo];
        if (cur < 0) break;
    }
    return best;
}

bool NeighborIngressPolicy::allows_prefix_and_accepted(
    const ip_stack::IpAddr& src_ip) const noexcept {
    if (!src_ip.valid() || is_unspecified_addr(src_ip) || is_zero_net_v4(src_ip) ||
        is_loopback_addr(src_ip) || is_multicast_or_broadcast_addr(src_ip) ||
        is_reserved_v4(src_ip) || is_link_local_v4(src_ip) ||
        is_link_local_v6(src_ip) || is_ipv4_mapped_v6(src_ip)) {
        return false;
    }
    if (allow_in_prefixes.empty()) return false;
    bool authorized_by_policy = false;
    for (const auto& rule : allow_in_prefixes) {
        if (rule.contains_addr(src_ip)) {
            authorized_by_policy = true;
            break;
        }
    }
    if (!authorized_by_policy) return false;
    return src_ip.is_v4() ? accepted_v4.contains(src_ip) : accepted_v6.contains(src_ip);
}

void FibSnapshot::add_route(FibRouteEntry entry) {
    if (!entry.prefix.network.valid()) return;
    entry.prefix = canonicalize_cidr(entry.prefix);
    if (entry.disposition == FibDisposition::PeerLink) {
        if (entry.ecmp_legs.empty() && entry.peer_link) {
            FibEcmpNextHop leg;
            leg.neighbor_name = entry.neighbor_name;
            leg.peer_link = entry.peer_link;
            leg.link_retired = entry.link_retired;
            leg.hash_seed = compute_ecmp_leg_seed(leg.neighbor_name);
            entry.ecmp_legs.push_back(std::move(leg));
        } else if (!entry.ecmp_legs.empty()) {
            for (auto& leg : entry.ecmp_legs) {
                if (leg.hash_seed == 0) {
                    leg.hash_seed = compute_ecmp_leg_seed(leg.neighbor_name);
                }
            }
            if (!entry.peer_link) {
                entry.neighbor_name = entry.ecmp_legs.front().neighbor_name;
                entry.peer_link = entry.ecmp_legs.front().peer_link;
                entry.link_retired = entry.ecmp_legs.front().link_retired;
            }
        }
    }
    const int32_t idx = static_cast<int32_t>(entries_.size());
    const bool is_v4 = entry.prefix.network.is_v4();
    entries_.push_back(std::move(entry));
    if (is_v4) {
        v4_trie_.insert(entries_[static_cast<size_t>(idx)].prefix, idx);
    } else {
        v6_trie_.insert(entries_[static_cast<size_t>(idx)].prefix, idx);
    }
}

void FibSnapshot::set_neighbor_ingress(std::string neighbor_name, NeighborIngressPolicy policy) {
    neighbor_ingress_.insert_or_assign(std::move(neighbor_name), std::move(policy));
}

const FibRouteEntry* FibSnapshot::lookup(const ip_stack::IpAddr& dst) const noexcept {
    if (!dst.valid()) return nullptr;
    const int32_t idx = dst.is_v4() ? v4_trie_.longest_prefix_match(dst)
                                    : v6_trie_.longest_prefix_match(dst);
    if (idx < 0 || static_cast<size_t>(idx) >= entries_.size()) return nullptr;
    return &entries_[static_cast<size_t>(idx)];
}

const NeighborIngressPolicy* FibSnapshot::neighbor_ingress(
    const std::string& neighbor_name) const noexcept {
    const auto it = neighbor_ingress_.find(neighbor_name);
    return (it != neighbor_ingress_.end()) ? &it->second : nullptr;
}

const NeighborIngressPolicy* FibSnapshot::validate_ingress_source_policy(
    const std::string& ingress_neighbor,
    const ip_stack::IpAddr& src_ip) const noexcept {
    const auto it = neighbor_ingress_.find(ingress_neighbor);
    if (it == neighbor_ingress_.end()) return nullptr;
    if ((icmp_source_v4_.has_value() && src_ip == *icmp_source_v4_) ||
        (icmp_source_v6_.has_value() && src_ip == *icmp_source_v6_)) {
        return nullptr;
    }
    if (!it->second.allows_prefix_and_accepted(src_ip)) return nullptr;

    const FibRouteEntry* best = lookup(src_ip);
    // Reject remote packets spoofing any address belonging to this router's own LocalTun,
    // even when strict_rpf is disabled and a covering supernet/default route was accepted.
    if (best != nullptr && best->disposition == FibDisposition::LocalTun) {
        return nullptr;
    }

    if (it->second.strict_rpf) {
        if (best == nullptr || best->disposition != FibDisposition::PeerLink) {
            return nullptr;
        }
        bool matches_leg = (best->neighbor_name == ingress_neighbor);
        if (!matches_leg) {
            for (const auto& leg : best->ecmp_legs) {
                if (leg.neighbor_name == ingress_neighbor) {
                    matches_leg = true;
                    break;
                }
            }
        }
        if (!matches_leg) {
            return nullptr;
        }
    }
    return &it->second;
}

uint16_t ipv4_header_checksum(const uint8_t* hdr, size_t ihl_bytes) noexcept {
    return finalize_checksum(ones_complement_sum_be(hdr, ihl_bytes));
}

void decrement_ipv4_ttl_rfc1624(uint8_t* ip_hdr) noexcept {
    const uint8_t old_ttl = ip_hdr[8];
    const uint8_t new_ttl = static_cast<uint8_t>(old_ttl - 1u);
    const uint8_t proto = ip_hdr[9];

    // RFC 1624 Eq. 3: HC' = ~(~HC + ~m + m')
    const uint16_t hc = read_be16(ip_hdr + 10);
    const uint16_t m = static_cast<uint16_t>((static_cast<uint16_t>(old_ttl) << 8) | proto);
    const uint16_t m_prime = static_cast<uint16_t>((static_cast<uint16_t>(new_ttl) << 8) | proto);

    uint32_t sum = static_cast<uint32_t>(static_cast<uint16_t>(~hc)) +
                   static_cast<uint32_t>(static_cast<uint16_t>(~m)) +
                   static_cast<uint32_t>(m_prime);
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    const uint16_t hc_prime = static_cast<uint16_t>(~sum & 0xFFFFu);
    ip_hdr[8] = new_ttl;
    write_be16(ip_hdr + 10, hc_prime);
}

uint32_t compute_flow_hash(std::span<const uint8_t> pkt) noexcept {
    if (pkt.size() < 20) return 1u;
    const uint8_t version = pkt[0] >> 4;
    uint64_t h = 14695981039346656037ULL;

    if (version == 4) {
        const size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl > pkt.size()) return 1u;
        const uint16_t total_len = read_be16(pkt.data() + 2);
        if (total_len < ihl || total_len > pkt.size()) return 1u;

        const uint8_t family_tag = 4;
        h = fnv1a_mix(h, &family_tag, 1);
        h = fnv1a_mix(h, pkt.data() + 12, 8);  // src(4) + dst(4)
        const uint8_t proto = pkt[9];
        h = fnv1a_mix(h, &proto, 1);

        const uint16_t flags_frag = read_be16(pkt.data() + 6);
        const bool is_frag = (flags_frag & 0x3FFFu) != 0;  // MF (0x2000) or offset (0x1FFF)
        const uint8_t frag_tag = is_frag ? 1 : 0;
        h = fnv1a_mix(h, &frag_tag, 1);

        if (is_frag) {
            const uint32_t frag_id = read_be16(pkt.data() + 4);
            h = fnv1a_u32(h, frag_id);
        } else if ((proto == kProtoTcp || proto == kProtoUdp) && ihl + 4 <= total_len) {
            h = fnv1a_mix(h, pkt.data() + ihl, 4);  // sport(2) + dport(2)
        } else {
            h = fnv1a_u32(h, 0);
        }
        return finalize_flow_hash(h);
    }

    if (version == 6) {
        if (pkt.size() < 40) return 1u;
        const auto walk = walk_ipv6_extension_headers(pkt);
        if (!walk.valid) return 1u;
        const size_t total_len = 40 + static_cast<size_t>(read_be16(pkt.data() + 4));

        const uint8_t family_tag = 6;
        h = fnv1a_mix(h, &family_tag, 1);
        h = fnv1a_mix(h, pkt.data() + 8, 32);  // src(16) + dst(16)
        const uint8_t hash_proto = walk.is_fragmented ? walk.frag_proto : walk.upper_proto;
        h = fnv1a_mix(h, &hash_proto, 1);

        const uint8_t frag_tag = walk.is_fragmented ? 1 : 0;
        h = fnv1a_mix(h, &frag_tag, 1);

        if (walk.is_fragmented) {
            h = fnv1a_u32(h, walk.frag_id);
        } else if ((walk.upper_proto == kProtoTcp || walk.upper_proto == kProtoUdp) &&
                   walk.upper_offset + 4 <= total_len) {
            h = fnv1a_mix(h, pkt.data() + walk.upper_offset, 4);
        } else {
            h = fnv1a_u32(h, 0);
        }
        return finalize_flow_hash(h);
    }

    return 1u;
}

FibRouter::FibRouter(double icmp_rate_per_sec, double icmp_burst)
    : instance_id_(g_next_fib_router_id.fetch_add(1, std::memory_order_relaxed)),
      ns_per_token_(icmp_rate_per_sec > 0.0
                        ? static_cast<uint64_t>(1e9 / icmp_rate_per_sec)
                        : UINT64_MAX),
      max_burst_ns_((icmp_rate_per_sec > 0.0 && icmp_burst > 0.0)
                        ? static_cast<uint64_t>((1e9 / icmp_rate_per_sec) * icmp_burst)
                        : 0) {
    auto initial = std::make_shared<FibSnapshot>();
    initial->set_generation(1);
    published_snapshot_ = initial;
    published_gen_.store(1, std::memory_order_release);
    published_devices_ = std::make_shared<DeviceBinding>();
    device_gen_.store(1, std::memory_order_release);
}

FibRouter::~FibRouter() {
    auto& slot = g_tls_fib_cache[instance_id_ & 15u];
    if (slot.router_id == instance_id_ && slot.pin_depth == 0) {
        slot.router_id = 0;
        slot.generation = 0;
        slot.device_gen = 0;
        slot.snapshot.reset();
        slot.devices.reset();
    }
}

void FibRouter::publish_snapshot(std::shared_ptr<const FibSnapshot> snapshot) {
    if (!snapshot) {
        snapshot = std::make_shared<FibSnapshot>();
    }
    uint64_t new_gen = 0;
    {
        SpinLockGuard guard(snapshot_latch_);
        new_gen = published_gen_.load(std::memory_order_relaxed) + 1;
        auto mutable_copy = std::const_pointer_cast<FibSnapshot>(snapshot);
        mutable_copy->set_generation(new_gen);
        published_snapshot_ = std::move(snapshot);
        published_gen_.store(new_gen, std::memory_order_release);
    }
}

std::shared_ptr<const FibSnapshot> FibRouter::load_published_slow(
    uint64_t& out_gen) const noexcept {
    SpinLockGuard guard(snapshot_latch_);
    out_gen = published_gen_.load(std::memory_order_relaxed);
    return published_snapshot_;
}

std::shared_ptr<const FibRouter::DeviceBinding> FibRouter::load_devices_slow(
    uint64_t& out_gen) const noexcept {
    SpinLockGuard guard(device_latch_);
    out_gen = device_gen_.load(std::memory_order_relaxed);
    return published_devices_;
}

std::shared_ptr<const FibSnapshot> FibRouter::current_snapshot() const noexcept {
    const uint64_t gen = published_gen_.load(std::memory_order_acquire);
    auto& slot = g_tls_fib_cache[instance_id_ & 15u];
    if (slot.router_id == instance_id_ && slot.generation == gen && slot.snapshot) [[likely]] {
        return slot.snapshot;
    }
    uint64_t fresh_gen = 0;
    auto fresh = load_published_slow(fresh_gen);
    if (slot.pin_depth == 0 && fresh) {
        if (slot.router_id != instance_id_) {
            slot.device_gen = 0;
            slot.devices.reset();
        }
        slot.router_id = instance_id_;
        slot.generation = fresh_gen;
        slot.snapshot = fresh;
    }
    return fresh;
}

void FibRouter::set_tun_device(std::shared_ptr<TunDevice> tun) {
    SpinLockGuard guard(device_latch_);
    auto next = std::make_shared<DeviceBinding>(*published_devices_);
    next->tun = std::move(tun);
    published_devices_ = std::move(next);
    device_gen_.fetch_add(1, std::memory_order_release);
}

void FibRouter::set_host_gateway_sink(HostGatewaySinkFn sink) {
    SpinLockGuard guard(device_latch_);
    auto next = std::make_shared<DeviceBinding>(*published_devices_);
    next->host_gateway_sink = std::move(sink);
    published_devices_ = std::move(next);
    device_gen_.fetch_add(1, std::memory_order_release);
}

void FibRouter::set_transit_pep(std::shared_ptr<TransitTcpPep> pep) {
    SpinLockGuard guard(device_latch_);
    auto next = std::make_shared<DeviceBinding>(*published_devices_);
    next->transit_pep = std::move(pep);
    has_transit_pep_.store(next->transit_pep != nullptr, std::memory_order_release);
    published_devices_ = std::move(next);
    device_gen_.fetch_add(1, std::memory_order_release);
}

bool FibRouter::emit_pep_packet(std::span<const uint8_t> pkt) {
    if (pkt.size() < 20) return false;
    std::span<const uint8_t> trimmed = pkt;
    ip_stack::IpAddr src_ip{};
    ip_stack::IpAddr dst_ip{};
    if (!ip_stack::trim_and_extract_ips(trimmed, src_ip, dst_ip) ||
        trimmed.size() != pkt.size()) {
        return false;
    }
    const uint64_t gen = published_gen_.load(std::memory_order_acquire);
    const uint64_t dgen = device_gen_.load(std::memory_order_acquire);
    auto& slot = g_tls_fib_cache[instance_id_ & 15u];
    std::shared_ptr<const FibSnapshot> snap_owner;
    std::shared_ptr<const DeviceBinding> dev_owner;
    const FibSnapshot* snap_ptr = nullptr;
    const DeviceBinding* dev_ptr = nullptr;
    bool pinned = false;
    if (slot.router_id == instance_id_ && slot.generation == gen && slot.device_gen == dgen &&
        slot.snapshot && slot.devices) [[likely]] {
        ++slot.pin_depth;
        pinned = true;
        snap_ptr = slot.snapshot.get();
        dev_ptr = static_cast<const DeviceBinding*>(slot.devices.get());
    } else {
        uint64_t fg = 0, fdg = 0;
        snap_owner = load_published_slow(fg);
        dev_owner = load_devices_slow(fdg);
        if (!snap_owner || !dev_owner) return false;
        if (slot.pin_depth == 0) {
            slot.router_id = instance_id_;
            slot.generation = fg;
            slot.device_gen = fdg;
            slot.snapshot = snap_owner;
            slot.devices = dev_owner;
            ++slot.pin_depth;
            pinned = true;
            snap_ptr = slot.snapshot.get();
            dev_ptr = static_cast<const DeviceBinding*>(slot.devices.get());
        } else {
            snap_ptr = snap_owner.get();
            dev_ptr = dev_owner.get();
        }
    }
    struct PinGuard {
        TlsFibCacheSlot* s;
        bool p;
        ~PinGuard() {
            if (p) --s->pin_depth;
        }
    } pin_guard{&slot, pinned};

    const FibRouteEntry* route = snap_ptr->lookup(dst_ip);
    if (route == nullptr || route->disposition == FibDisposition::Drop) {
        return false;
    }
    return emit_egress(*snap_ptr, *dev_ptr, *route, pkt, pkt, src_ip, dst_ip);
}

void FibRouter::on_peer_packet(const std::string& ingress_neighbor,
                               std::span<const uint8_t> pkt) {
    forward_internal(&ingress_neighbor, false, pkt);
}

void FibRouter::on_tun_packet(std::span<const uint8_t> pkt) {
    forward_internal(nullptr, false, pkt);
}

void FibRouter::on_host_gateway_packet(std::span<const uint8_t> pkt) {
    forward_internal(nullptr, true, pkt);
}

void FibRouter::forward_internal(const std::string* ingress_neighbor,
                                 bool is_transit_from_gateway,
                                 std::span<const uint8_t> pkt) {
    // 1. Single-pass frame boundary, IPv4 header checksum, and address extraction.
    if (pkt.size() < 20) {
        malformed_drops_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    const uint8_t version = pkt[0] >> 4;
    ip_stack::IpAddr src_ip{};
    ip_stack::IpAddr dst_ip{};
    if (version == 4) {
        const size_t ipv4_ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4;
        if (ipv4_ihl < 20 || ipv4_ihl > pkt.size()) {
            malformed_drops_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        const uint16_t total_len = read_be16(pkt.data() + 2);
        if (total_len != pkt.size()) {
            malformed_drops_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (ipv4_header_checksum(pkt.data(), ipv4_ihl) != 0) {
            malformed_drops_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        src_ip.family = 4;
        dst_ip.family = 4;
        std::memcpy(src_ip.bytes.data(), pkt.data() + 12, 4);
        std::memcpy(dst_ip.bytes.data(), pkt.data() + 16, 4);
    } else if (version == 6) {
        if (pkt.size() < 40) {
            malformed_drops_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        const uint16_t payload_len = read_be16(pkt.data() + 4);
        if (40 + static_cast<size_t>(payload_len) != pkt.size()) {
            malformed_drops_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        src_ip.family = 6;
        dst_ip.family = 6;
        std::memcpy(src_ip.bytes.data(), pkt.data() + 8, 16);
        std::memcpy(dst_ip.bytes.data(), pkt.data() + 24, 16);
    } else {
        malformed_drops_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    // 2. Lock-free thread-local generation-cached FibSnapshot & DeviceBinding pin
    //    (zero locks, zero atomic refcount ops across all link RX threads).
    struct ScopedTlsSnapshot {
        TlsFibCacheSlot* pinned_slot{nullptr};
        std::shared_ptr<const FibSnapshot> fallback_owner;
        std::shared_ptr<const DeviceBinding> fallback_dev_owner;
        const FibSnapshot* ptr{nullptr};
        const DeviceBinding* dev_ptr{nullptr};

        ~ScopedTlsSnapshot() {
            if (pinned_slot != nullptr) {
                --pinned_slot->pin_depth;
            }
        }
    } snap_guard;

    const uint64_t gen = published_gen_.load(std::memory_order_acquire);
    const uint64_t dgen = device_gen_.load(std::memory_order_acquire);
    auto& slot = g_tls_fib_cache[instance_id_ & 15u];
    if (slot.router_id == instance_id_ && slot.generation == gen && slot.device_gen == dgen &&
        slot.snapshot && slot.devices) [[likely]] {
        ++slot.pin_depth;
        snap_guard.pinned_slot = &slot;
        snap_guard.ptr = slot.snapshot.get();
        snap_guard.dev_ptr = static_cast<const DeviceBinding*>(slot.devices.get());
    } else {
        uint64_t fresh_gen = 0;
        uint64_t fresh_dgen = 0;
        auto fresh = load_published_slow(fresh_gen);
        auto fresh_dev = load_devices_slow(fresh_dgen);
        if (!fresh || !fresh_dev) {
            fib_drops_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (slot.pin_depth == 0) {
            slot.router_id = instance_id_;
            slot.generation = fresh_gen;
            slot.device_gen = fresh_dgen;
            slot.snapshot = std::move(fresh);
            slot.devices = std::move(fresh_dev);
            ++slot.pin_depth;
            snap_guard.pinned_slot = &slot;
            snap_guard.ptr = slot.snapshot.get();
            snap_guard.dev_ptr = static_cast<const DeviceBinding*>(slot.devices.get());
        } else {
            snap_guard.ptr = fresh.get();
            snap_guard.dev_ptr = fresh_dev.get();
            snap_guard.fallback_owner = std::move(fresh);
            snap_guard.fallback_dev_owner = std::move(fresh_dev);
        }
    }
    const FibSnapshot& snap = *snap_guard.ptr;
    const DeviceBinding& devices = *snap_guard.dev_ptr;

    // 3. Per-neighbor ingress source policy & optional strict RPF check (single lookup).
    const NeighborIngressPolicy* in_pol = nullptr;
    if (ingress_neighbor != nullptr) {
        in_pol = snap.validate_ingress_source_policy(*ingress_neighbor, src_ip);
        if (in_pol == nullptr) {
            rpf_drops_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }

    // 4. Never forward packets destined to loopback, link-local, multicast/broadcast,
    //    or unspecified addresses (even when an overlay 0.0.0.0/0 or ::/0 default route exists),
    //    nor packets carrying multicast/broadcast source addresses.
    if (is_non_routable_packet_dst(dst_ip) || is_multicast_or_broadcast_addr(src_ip)) {
        fib_drops_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    // 5. Destination LPM lookup.
    const FibRouteEntry* route = snap.lookup(dst_ip);
    if (route == nullptr || route->disposition == FibDisposition::Drop) {
        fib_drops_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    // 6. Transit vs host-bound TTL / Hop Limit handling:
    //    - Packets destined for `LocalTun` are delivered without a second router decrement
    //      (rejecting only invalid zero TTL/HopLimit).
    //    - Transit packets (`peer -> peer`, `peer -> HostGateway`, `HostGateway -> peer`)
    //      decrement IPv4 TTL / IPv6 Hop Limit once and return ICMP Time Exceeded when `<= 1`.
    const uint8_t hop_limit = (version == 4) ? pkt[8] : pkt[7];
    const bool is_transit =
        (route->disposition != FibDisposition::LocalTun) &&
        (ingress_neighbor != nullptr || is_transit_from_gateway);

    if (hop_limit == 0 || (is_transit && hop_limit <= 1)) {
        ttl_expired_drops_.fetch_add(1, std::memory_order_relaxed);
        maybe_send_icmp_time_exceeded(snap, pkt, src_ip, dst_ip);
        return;
    }

    if (!is_transit) {
        (void)emit_egress(snap, devices, *route, pkt, pkt, src_ip, dst_ip);
        return;
    }

    // Optional transparent Split-TCP PEP for peer-to-peer transit TCP flows.
    // Reuses the already-pinned lock-free DeviceBinding and computes egress flow_hash once.
    PeerLink* preselected_peer = nullptr;
    uint32_t precomputed_flow_hash = 0;
    if (has_transit_pep_.load(std::memory_order_relaxed) &&
        ingress_neighbor != nullptr &&
        route->disposition == FibDisposition::PeerLink &&
        route->neighbor_name != *ingress_neighbor) {
        if (TransitTcpPep* pep = devices.transit_pep.get(); pep != nullptr) {
            precomputed_flow_hash = compute_flow_hash(pkt);
            preselected_peer = select_live_ecmp_peer_link(*route, precomputed_flow_hash);
            uint16_t egress_mtu = 1360;
            bool egress_datagram = false;
            uint32_t egress_rtt_us = 0;
            if (preselected_peer != nullptr) {
                const uint16_t m = preselected_peer->effective_mtu();
                if (m > 0) egress_mtu = m;
                egress_datagram = preselected_peer->is_datagram_transport();
                egress_rtt_us = preselected_peer->fast_rtt_us();
            }
            uint16_t ingress_mtu = egress_mtu;
            bool ingress_datagram = egress_datagram;
            uint32_t ingress_rtt_us = 0;
            if (in_pol != nullptr && in_pol->link_mtu > 0) {
                ingress_mtu = in_pol->link_mtu;
                ingress_datagram = in_pol->is_datagram_transport;
                if (in_pol->peer_link) {
                    ingress_rtt_us = in_pol->peer_link->fast_rtt_us();
                }
            } else if (const FibRouteEntry* rev = snap.lookup(src_ip);
                       rev != nullptr && rev->disposition == FibDisposition::PeerLink) {
                if (auto* rpl = select_live_ecmp_peer_link(*rev, precomputed_flow_hash)) {
                    const uint16_t m = rpl->effective_mtu();
                    if (m > 0) ingress_mtu = m;
                    ingress_datagram = rpl->is_datagram_transport();
                    ingress_rtt_us = rpl->fast_rtt_us();
                }
            }
            const bool transport_mismatch = (ingress_datagram != egress_datagram);
            const uint32_t combined_rtt_ms = (ingress_rtt_us + egress_rtt_us) / 1000u;
            const uint32_t min_rtt_ms = pep->min_combined_rtt_ms();
            const bool only_mismatch = pep->only_on_transport_mismatch();
            const bool trigger_match =
                (!only_mismatch && min_rtt_ms == 0) ||
                (only_mismatch && transport_mismatch) ||
                (min_rtt_ms > 0 && combined_rtt_ms >= min_rtt_ms);
            const bool skip_fast =
                pep->active_session_count() == 0 && (!pep->enabled() || !trigger_match);
            if (!skip_fast &&
                pep->on_transit_packet(pkt, src_ip, dst_ip, ingress_mtu, egress_mtu,
                                       transport_mismatch, combined_rtt_ms)) {
                return;
            }
        }
    }

    // Transit packets decrement TTL / Hop Limit on a stack scratch buffer for standard and jumbo MTUs,
    // avoiding per-packet heap allocations on the forwarding hot path.
    alignas(8) uint8_t stack_buf[9216];
    std::vector<uint8_t> jumbo_owned;
    uint8_t* mut_ptr = stack_buf;
    if (pkt.size() <= sizeof(stack_buf)) {
        std::memcpy(stack_buf, pkt.data(), pkt.size());
    } else {
        jumbo_owned.assign(pkt.begin(), pkt.end());
        mut_ptr = jumbo_owned.data();
    }
    if (version == 4) {
        decrement_ipv4_ttl_rfc1624(mut_ptr);
    } else {
        mut_ptr[7] = static_cast<uint8_t>(mut_ptr[7] - 1u);
    }
    (void)emit_egress(snap, devices, *route, pkt, std::span<const uint8_t>(mut_ptr, pkt.size()),
                      src_ip, dst_ip, preselected_peer, precomputed_flow_hash);
}

bool FibRouter::emit_egress(const FibSnapshot& snap,
                            const DeviceBinding& devices,
                            const FibRouteEntry& route,
                            std::span<const uint8_t> orig_validated_pkt,
                            std::span<const uint8_t> working_pkt,
                            const ip_stack::IpAddr& src_ip,
                            const ip_stack::IpAddr& dst_ip,
                            PeerLink* preselected_peer,
                            uint32_t precomputed_flow_hash) {
    (void)orig_validated_pkt;
    uint16_t egress_mtu = 1360;
    PeerLink* peer_link_raw = nullptr;
    uint32_t peer_flow_hash = 0;
    TunDevice* tun_raw = nullptr;
    const HostGatewaySinkFn* gw_sink = nullptr;
    std::atomic<uint64_t>* ok_counter = nullptr;

    if (route.disposition == FibDisposition::PeerLink) {
        if (preselected_peer != nullptr) {
            peer_link_raw = preselected_peer;
            peer_flow_hash = precomputed_flow_hash;
        } else {
            peer_flow_hash = (precomputed_flow_hash != 0)
                                 ? precomputed_flow_hash
                                 : compute_flow_hash(working_pkt);
            peer_link_raw = select_live_ecmp_peer_link(route, peer_flow_hash);
        }
        if (peer_link_raw == nullptr) {
            link_unavailable_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        egress_mtu = peer_link_raw->effective_mtu();
        if (egress_mtu == 0) egress_mtu = 1360;
        ok_counter = &forwarded_to_peer_;
    } else if (route.disposition == FibDisposition::LocalTun) {
        tun_raw = devices.tun.get();
        if (tun_raw == nullptr) {
            fib_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        egress_mtu = tun_raw->mtu();
        if (egress_mtu == 0) egress_mtu = 1360;
        ok_counter = &delivered_to_tun_;
    } else if (route.disposition == FibDisposition::HostGateway) {
        tun_raw = devices.tun.get();
        if (devices.host_gateway_sink) {
            gw_sink = &devices.host_gateway_sink;
            egress_mtu = tun_raw ? tun_raw->mtu() : 1500;
            if (egress_mtu == 0) egress_mtu = 1500;
        } else if (tun_raw != nullptr) {
            egress_mtu = tun_raw->mtu();
            if (egress_mtu == 0) egress_mtu = 1360;
        } else {
            fib_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        ok_counter = &delivered_to_gateway_;
    } else {
        fib_drops_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }

    if (working_pkt.size() <= egress_mtu) {
        // Clamp TCP SYN / SYN|ACK MSS options to the egress path MTU so mixed-MTU
        // links (e.g. 1408 B Fake-TCP WireGuard <-> 4000 B Nitrogen TCP) negotiate
        // the bottleneck MSS during the handshake without PMTUD blackholes.
        alignas(8) uint8_t mss_stack_buf[256];
        std::vector<uint8_t> mss_heap_buf;
        std::span<const uint8_t> emit_pkt = working_pkt;
        if (needs_tcp_syn_mss_clamp(working_pkt, egress_mtu)) {
            uint8_t* dst_buf = mss_stack_buf;
            if (working_pkt.size() <= sizeof(mss_stack_buf)) {
                std::memcpy(mss_stack_buf, working_pkt.data(), working_pkt.size());
            } else {
                mss_heap_buf.assign(working_pkt.begin(), working_pkt.end());
                dst_buf = mss_heap_buf.data();
            }
            if (clamp_tcp_syn_mss_in_place(dst_buf, working_pkt.size(), egress_mtu)) {
                emit_pkt = std::span<const uint8_t>(dst_buf, working_pkt.size());
            }
        }
        bool sent = false;
        if (peer_link_raw != nullptr) {
            sent = peer_link_raw->send_ip_packet(emit_pkt, peer_flow_hash);
        } else if (gw_sink != nullptr) {
            sent = (*gw_sink)(emit_pkt, route.gateway);
        } else if (tun_raw != nullptr) {
            sent = tun_raw->write_packet(emit_pkt);
        }
        if (sent) {
            ok_counter->fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        return false;
    }

    // Packet exceeds `egress_mtu`:
    // - IPv6: never fragment at transit routers (RFC 8200); return ICMPv6 Packet Too Big.
    // - IPv4 with DF set: return ICMPv4 Fragmentation Needed (Type 3, Code 4).
    // - IPv4 with DF clear: fragment in user space per RFC 791.
    if (src_ip.is_v6()) {
        mtu_drops_.fetch_add(1, std::memory_order_relaxed);
        maybe_send_icmp_mtu_exceeded(snap, working_pkt, src_ip, dst_ip, egress_mtu);
        return false;
    }

    const bool df_set = (working_pkt[6] & 0x40u) != 0;
    if (df_set) {
        mtu_drops_.fetch_add(1, std::memory_order_relaxed);
        maybe_send_icmp_mtu_exceeded(snap, working_pkt, src_ip, dst_ip, egress_mtu);
        return false;
    }

    std::function<bool(std::span<const uint8_t>)> send_one;
    if (peer_link_raw != nullptr) {
        send_one = [peer_link_raw](std::span<const uint8_t> frame) {
            const uint32_t fh = compute_flow_hash(frame);
            return peer_link_raw->send_ip_packet(frame, fh);
        };
    } else if (gw_sink != nullptr) {
        const auto gw = route.gateway;
        send_one = [gw_sink, gw](std::span<const uint8_t> frame) {
            return (*gw_sink)(frame, gw);
        };
    } else {
        send_one = [tun_raw](std::span<const uint8_t> frame) {
            return tun_raw->write_packet(frame);
        };
    }

    if (fragment_and_emit_ipv4(route, working_pkt, egress_mtu, send_one)) {
        ok_counter->fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    mtu_drops_.fetch_add(1, std::memory_order_relaxed);
    return false;
}

bool FibRouter::fragment_and_emit_ipv4(
    const FibRouteEntry& route,
    std::span<const uint8_t> pkt,
    uint16_t egress_mtu,
    const std::function<bool(std::span<const uint8_t>)>& send_fn) {
    (void)route;
    if (pkt.size() < 20) return false;
    const size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4;
    if (ihl < 20 || ihl > pkt.size()) return false;

    const size_t payload_len = pkt.size() - ihl;
    const uint16_t orig_flags_frag = read_be16(pkt.data() + 6);
    const bool orig_mf = (orig_flags_frag & 0x2000u) != 0;
    const uint16_t orig_offset_units = static_cast<uint16_t>(orig_flags_frag & 0x1FFFu);

    // Extract RFC 791 copied options (`(opt_type & 0x80) != 0`) for subsequent fragments.
    std::vector<uint8_t> copied_opts;
    if (ihl > 20) {
        size_t pos = 20;
        while (pos < ihl) {
            const uint8_t opt_type = pkt[pos];
            if (opt_type == 0) break;  // EOL
            if (opt_type == 1) {       // NOP (copy flag == 0)
                ++pos;
                continue;
            }
            if (pos + 1 >= ihl) return false;
            const uint8_t opt_len = pkt[pos + 1];
            if (opt_len < 2 || pos + opt_len > ihl) return false;
            if ((opt_type & 0x80u) != 0) {
                copied_opts.insert(copied_opts.end(),
                                   pkt.begin() + static_cast<std::ptrdiff_t>(pos),
                                   pkt.begin() + static_cast<std::ptrdiff_t>(pos + opt_len));
            }
            pos += opt_len;
        }
        while ((copied_opts.size() % 4) != 0) {
            copied_opts.push_back(0);  // EOL padding
        }
        if (20 + copied_opts.size() > 60) return false;
    }

    const size_t hdr0_len = ihl;
    const size_t hdrN_len = 20 + copied_opts.size();
    if (egress_mtu < hdr0_len + 8 || egress_mtu < hdrN_len + 8) {
        return false;
    }

    size_t cur_off = 0;
    size_t frag_idx = 0;
    bool all_ok = true;

    while (cur_off < payload_len) {
        const size_t hdr_len = (frag_idx == 0) ? hdr0_len : hdrN_len;
        const size_t max_chunk = static_cast<size_t>(egress_mtu) - hdr_len;
        const size_t rem = payload_len - cur_off;

        size_t chunk_len = 0;
        bool is_last_subfrag = false;
        if (rem <= max_chunk) {
            chunk_len = rem;
            is_last_subfrag = true;
        } else {
            chunk_len = max_chunk & ~size_t(7);
            if (chunk_len == 0) return false;
            is_last_subfrag = false;
        }

        const uint32_t new_offset_units =
            static_cast<uint32_t>(orig_offset_units) + static_cast<uint32_t>(cur_off / 8);
        if (new_offset_units > 0x1FFFu) return false;

        const bool new_mf = !is_last_subfrag || orig_mf;
        const uint16_t new_flags_frag =
            static_cast<uint16_t>((new_mf ? 0x2000u : 0u) | (new_offset_units & 0x1FFFu));
        const uint16_t frag_total_len = static_cast<uint16_t>(hdr_len + chunk_len);

        std::vector<uint8_t> frag;
        frag.reserve(frag_total_len);
        if (frag_idx == 0) {
            frag.insert(frag.end(), pkt.begin(),
                        pkt.begin() + static_cast<std::ptrdiff_t>(hdr0_len));
        } else {
            frag.insert(frag.end(), pkt.begin(), pkt.begin() + 20);
            if (!copied_opts.empty()) {
                frag.insert(frag.end(), copied_opts.begin(), copied_opts.end());
            }
        }
        frag[0] = static_cast<uint8_t>(0x40u | ((hdr_len / 4) & 0x0Fu));
        write_be16(frag.data() + 2, frag_total_len);
        write_be16(frag.data() + 6, new_flags_frag);
        frag[10] = 0;
        frag[11] = 0;
        const uint16_t csum = ipv4_header_checksum(frag.data(), hdr_len);
        write_be16(frag.data() + 10, csum);

        const auto pay_begin = pkt.begin() + static_cast<std::ptrdiff_t>(ihl + cur_off);
        frag.insert(frag.end(), pay_begin, pay_begin + static_cast<std::ptrdiff_t>(chunk_len));

        if (send_fn(frag)) {
            ipv4_fragments_sent_.fetch_add(1, std::memory_order_relaxed);
        } else {
            all_ok = false;
        }
        cur_off += chunk_len;
        ++frag_idx;
    }
    return all_ok;
}

bool FibRouter::consume_icmp_token() noexcept {
    if (ns_per_token_ == UINT64_MAX || max_burst_ns_ == 0) return false;
    const uint64_t now = monotonic_now_ns();
    uint64_t cur = bucket_zero_ns_.load(std::memory_order_relaxed);
    for (;;) {
        const uint64_t floor_ns = (now > max_burst_ns_) ? (now - max_burst_ns_) : 0;
        const uint64_t base = std::max(cur, floor_ns);
        const uint64_t next = base + ns_per_token_;
        if (next > now + ns_per_token_) {
            return false;
        }
        if (bucket_zero_ns_.compare_exchange_weak(cur, next,
                                                  std::memory_order_relaxed,
                                                  std::memory_order_relaxed)) {
            return true;
        }
    }
}

void FibRouter::dispatch_generated_icmp(
    const FibSnapshot& snap,
    const ip_stack::IpAddr& target_ip,
    const std::function<std::vector<uint8_t>(uint16_t)>& build_fn) {
    const FibRouteEntry* back_route = snap.lookup(target_ip);
    if (back_route == nullptr || back_route->disposition == FibDisposition::Drop) {
        return;
    }
    if (!consume_icmp_token()) {
        icmp_rate_limited_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    if (back_route->disposition == FibDisposition::PeerLink) {
        // Select any live ECMP leg deterministically from target_ip bytes for generated ICMP.
        const uint64_t tseed = fnv1a_mix(14695981039346656037ULL, target_ip.bytes.data(),
                                         target_ip.is_v4() ? 4 : 16);
        PeerLink* link_raw = select_live_ecmp_peer_link(*back_route, finalize_flow_hash(tseed));
        if (link_raw == nullptr) {
            return;
        }
        uint16_t out_mtu = link_raw->effective_mtu();
        if (out_mtu == 0) out_mtu = 1280;
        auto icmp_pkt = build_fn(out_mtu);
        if (icmp_pkt.empty()) return;
        const uint32_t fh = compute_flow_hash(icmp_pkt);
        if (link_raw->send_ip_packet(icmp_pkt, fh)) {
            icmp_errors_sent_.fetch_add(1, std::memory_order_relaxed);
        }
        return;
    }

    std::shared_ptr<const DeviceBinding> devices;
    {
        SpinLockGuard guard(device_latch_);
        devices = published_devices_;
    }
    const auto& tun = devices->tun;
    const auto& gw_sink = devices->host_gateway_sink;
    if (back_route->disposition == FibDisposition::HostGateway && gw_sink) {
        const uint16_t out_mtu = tun ? tun->mtu() : 1500;
        auto icmp_pkt = build_fn(out_mtu == 0 ? 1500 : out_mtu);
        if (!icmp_pkt.empty() && gw_sink(icmp_pkt, back_route->gateway)) {
            icmp_errors_sent_.fetch_add(1, std::memory_order_relaxed);
        }
        return;
    }
    if (tun) {
        const uint16_t out_mtu = tun->mtu() == 0 ? 1360 : tun->mtu();
        auto icmp_pkt = build_fn(out_mtu);
        if (!icmp_pkt.empty() && tun->write_packet(icmp_pkt)) {
            icmp_errors_sent_.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

void FibRouter::maybe_send_icmp_time_exceeded(const FibSnapshot& snap,
                                              std::span<const uint8_t> offending_pkt,
                                              const ip_stack::IpAddr& offending_src,
                                              const ip_stack::IpAddr& offending_dst) {
    if (should_suppress_icmp_error(offending_pkt, offending_src, offending_dst)) {
        return;
    }
    if (offending_src.is_v4()) {
        if (!snap.icmp_source_v4().has_value()) return;
        const ip_stack::IpAddr icmp_src = *snap.icmp_source_v4();
        dispatch_generated_icmp(snap, offending_src, [&](uint16_t out_mtu) {
            const size_t cap = std::min<size_t>(576, out_mtu);
            if (cap <= 28) return std::vector<uint8_t>{};
            const size_t quote_len = std::min(offending_pkt.size(), cap - 28);
            const uint16_t total_len = static_cast<uint16_t>(28 + quote_len);
            const uint16_t ip_id = next_ip_id_.fetch_add(1, std::memory_order_relaxed);

            std::vector<uint8_t> out(total_len, 0);
            out[0] = 0x45;
            write_be16(out.data() + 2, total_len);
            write_be16(out.data() + 4, ip_id);
            out[8] = 64;
            out[9] = kProtoIcmpV4;
            std::memcpy(out.data() + 12, icmp_src.bytes.data(), 4);
            std::memcpy(out.data() + 16, offending_src.bytes.data(), 4);
            write_be16(out.data() + 10, ipv4_header_checksum(out.data(), 20));

            out[20] = 11;  // Time Exceeded
            out[21] = 0;   // TTL expired in transit
            std::memcpy(out.data() + 28, offending_pkt.data(), quote_len);
            const uint16_t icmp_csum =
                finalize_checksum(ones_complement_sum_be(out.data() + 20, 8 + quote_len));
            write_be16(out.data() + 22, icmp_csum);
            return out;
        });
        return;
    }

    if (!snap.icmp_source_v6().has_value()) return;
    const ip_stack::IpAddr icmp_src = *snap.icmp_source_v6();
    dispatch_generated_icmp(snap, offending_src, [&](uint16_t out_mtu) {
        const size_t cap = std::min<size_t>(1280, out_mtu);
        if (cap <= 48) return std::vector<uint8_t>{};
        const size_t quote_len = std::min(offending_pkt.size(), cap - 48);
        const uint16_t pay_len = static_cast<uint16_t>(8 + quote_len);

        std::vector<uint8_t> out(40 + pay_len, 0);
        out[0] = 0x60;
        write_be16(out.data() + 4, pay_len);
        out[6] = kProtoIcmpV6;
        out[7] = 64;
        std::memcpy(out.data() + 8, icmp_src.bytes.data(), 16);
        std::memcpy(out.data() + 24, offending_src.bytes.data(), 16);

        out[40] = 3;  // ICMPv6 Time Exceeded
        out[41] = 0;  // Hop limit exceeded in transit
        std::memcpy(out.data() + 48, offending_pkt.data(), quote_len);
        const uint16_t csum =
            compute_icmpv6_checksum(icmp_src, offending_src, out.data() + 40, pay_len);
        write_be16(out.data() + 42, csum);
        return out;
    });
}

void FibRouter::maybe_send_icmp_mtu_exceeded(const FibSnapshot& snap,
                                             std::span<const uint8_t> offending_pkt,
                                             const ip_stack::IpAddr& offending_src,
                                             const ip_stack::IpAddr& offending_dst,
                                             uint16_t next_hop_mtu) {
    if (should_suppress_icmp_error(offending_pkt, offending_src, offending_dst)) {
        return;
    }
    if (offending_src.is_v4()) {
        if (!snap.icmp_source_v4().has_value()) return;
        const ip_stack::IpAddr icmp_src = *snap.icmp_source_v4();
        dispatch_generated_icmp(snap, offending_src, [&](uint16_t out_mtu) {
            const size_t cap = std::min<size_t>(576, out_mtu);
            if (cap <= 28) return std::vector<uint8_t>{};
            const size_t quote_len = std::min(offending_pkt.size(), cap - 28);
            const uint16_t total_len = static_cast<uint16_t>(28 + quote_len);
            const uint16_t ip_id = next_ip_id_.fetch_add(1, std::memory_order_relaxed);

            std::vector<uint8_t> out(total_len, 0);
            out[0] = 0x45;
            write_be16(out.data() + 2, total_len);
            write_be16(out.data() + 4, ip_id);
            out[8] = 64;
            out[9] = kProtoIcmpV4;
            std::memcpy(out.data() + 12, icmp_src.bytes.data(), 4);
            std::memcpy(out.data() + 16, offending_src.bytes.data(), 4);
            write_be16(out.data() + 10, ipv4_header_checksum(out.data(), 20));

            out[20] = 3;  // Destination Unreachable
            out[21] = 4;  // Fragmentation Needed and DF Set
            write_be16(out.data() + 26, next_hop_mtu);
            std::memcpy(out.data() + 28, offending_pkt.data(), quote_len);
            const uint16_t icmp_csum =
                finalize_checksum(ones_complement_sum_be(out.data() + 20, 8 + quote_len));
            write_be16(out.data() + 22, icmp_csum);
            return out;
        });
        return;
    }

    if (!snap.icmp_source_v6().has_value()) return;
    const ip_stack::IpAddr icmp_src = *snap.icmp_source_v6();
    dispatch_generated_icmp(snap, offending_src, [&](uint16_t out_mtu) {
        const size_t cap = std::min<size_t>(1280, out_mtu);
        if (cap <= 48) return std::vector<uint8_t>{};
        const size_t quote_len = std::min(offending_pkt.size(), cap - 48);
        const uint16_t pay_len = static_cast<uint16_t>(8 + quote_len);

        std::vector<uint8_t> out(40 + pay_len, 0);
        out[0] = 0x60;
        write_be16(out.data() + 4, pay_len);
        out[6] = kProtoIcmpV6;
        out[7] = 64;
        std::memcpy(out.data() + 8, icmp_src.bytes.data(), 16);
        std::memcpy(out.data() + 24, offending_src.bytes.data(), 16);

        out[40] = 2;  // ICMPv6 Packet Too Big
        out[41] = 0;
        write_be32(out.data() + 44, static_cast<uint32_t>(next_hop_mtu));
        std::memcpy(out.data() + 48, offending_pkt.data(), quote_len);
        const uint16_t csum =
            compute_icmpv6_checksum(icmp_src, offending_src, out.data() + 40, pay_len);
        write_be16(out.data() + 42, csum);
        return out;
    });
}

FibStatsSnapshot FibRouter::stats() const noexcept {
    FibStatsSnapshot s;
    s.forwarded_to_peer = forwarded_to_peer_.load(std::memory_order_relaxed);
    s.delivered_to_tun = delivered_to_tun_.load(std::memory_order_relaxed);
    s.delivered_to_gateway = delivered_to_gateway_.load(std::memory_order_relaxed);
    s.ipv4_fragments_sent = ipv4_fragments_sent_.load(std::memory_order_relaxed);
    s.malformed_drops = malformed_drops_.load(std::memory_order_relaxed);
    s.rpf_drops = rpf_drops_.load(std::memory_order_relaxed);
    s.fib_drops = fib_drops_.load(std::memory_order_relaxed);
    s.ttl_expired_drops = ttl_expired_drops_.load(std::memory_order_relaxed);
    s.mtu_drops = mtu_drops_.load(std::memory_order_relaxed);
    s.link_unavailable_drops = link_unavailable_drops_.load(std::memory_order_relaxed);
    s.icmp_errors_sent = icmp_errors_sent_.load(std::memory_order_relaxed);
    s.icmp_rate_limited = icmp_rate_limited_.load(std::memory_order_relaxed);
    return s;
}

}  // namespace kerlico::bgp
