#include "kerlico/bgp/bgp.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <random>
#include <set>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico::bgp {

namespace {

constexpr uint8_t kAttrFlagOptional = 0x80;
constexpr uint8_t kAttrFlagTransitive = 0x40;
constexpr uint8_t kAttrFlagExtendedLen = 0x10;

constexpr uint8_t kAttrOrigin = 1;
constexpr uint8_t kAttrAsPath = 2;
constexpr uint8_t kAttrNextHop = 3;
constexpr uint8_t kAttrMed = 4;
constexpr uint8_t kAttrLocalPref = 5;
constexpr uint8_t kAttrAtomicAggregate = 6;
constexpr uint8_t kAttrAggregator = 7;
constexpr uint8_t kAttrCommunities = 8;
constexpr uint8_t kAttrOriginatorId = 9;
constexpr uint8_t kAttrClusterList = 10;
constexpr uint8_t kAttrMpReachNlri = 14;
constexpr uint8_t kAttrMpUnreachNlri = 15;
constexpr uint8_t kAttrAs4Path = 17;
constexpr uint8_t kAttrAs4Aggregator = 18;
constexpr uint8_t kAttrAigp = 26;
constexpr uint8_t kAttrLargeCommunities = 32;
constexpr uint8_t kAttrOtc = 35;

constexpr uint8_t kCapMpBgp = 1;
constexpr uint8_t kCapExtendedNextHop = 5;
constexpr uint8_t kCapExtendedMessage = 6;
constexpr uint8_t kCapBgpRole = 9;
constexpr uint8_t kCapFourOctetAsn = 65;
constexpr uint8_t kCapAddPath = 69;
constexpr uint8_t kCapLinkLocalNextHop = 71;

uint16_t read_u16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t read_u32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint64_t read_u64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(read_u32(p)) << 32) | static_cast<uint64_t>(read_u32(p + 4));
}

void push_u16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void push_u32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void push_u64(std::vector<uint8_t>& buf, uint64_t v) {
    push_u32(buf, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFULL));
    push_u32(buf, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

uint64_t sat_add_u64(uint64_t a, uint64_t b) noexcept {
    return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
}

void append_bgp_header(std::vector<uint8_t>& out, BgpMessageType type, size_t body_len) {
    out.insert(out.end(), 16, 0xFFu);
    push_u16(out, static_cast<uint16_t>(kBgpHeaderSize + body_len));
    out.push_back(static_cast<uint8_t>(type));
}

void append_attr(std::vector<uint8_t>& attrs,
                 uint8_t flags,
                 uint8_t code,
                 std::span<const uint8_t> val) {
    if (val.size() > 255) {
        attrs.push_back(static_cast<uint8_t>(flags | kAttrFlagExtendedLen));
        attrs.push_back(code);
        push_u16(attrs, static_cast<uint16_t>(val.size()));
    } else {
        attrs.push_back(static_cast<uint8_t>(flags & ~kAttrFlagExtendedLen));
        attrs.push_back(code);
        attrs.push_back(static_cast<uint8_t>(val.size()));
    }
    attrs.insert(attrs.end(), val.begin(), val.end());
}

void encode_nlri_prefix(std::vector<uint8_t>& out, const ip_stack::IpCidr& raw) {
    const ip_stack::IpCidr cidr = canonicalize_cidr(raw);
    const int max_bits = cidr.network.is_v4() ? 32 : 128;
    const uint8_t plen = static_cast<uint8_t>(std::clamp(cidr.prefix, 0, max_bits));
    const size_t octets = (static_cast<size_t>(plen) + 7u) / 8u;
    out.push_back(plen);
    if (octets > 0) {
        out.insert(out.end(), cidr.network.bytes.begin(),
                   cidr.network.bytes.begin() + static_cast<std::ptrdiff_t>(octets));
    }
}

void encode_nlri_entry(std::vector<uint8_t>& out,
                       const ip_stack::IpCidr& raw,
                       bool with_path_id,
                       uint32_t path_id) {
    if (with_path_id) {
        push_u32(out, path_id);
    }
    encode_nlri_prefix(out, raw);
}

bool decode_nlri_entries(const uint8_t* data,
                         size_t len,
                         uint8_t family,
                         bool with_path_id,
                         std::vector<ip_stack::IpCidr>& out_prefixes,
                         std::vector<BgpNlriEntry>& out_paths) {
    const uint8_t max_bits = (family == 4) ? 32 : 128;
    size_t pos = 0;
    while (pos < len) {
        uint32_t path_id = 0;
        if (with_path_id) {
            if (pos + 4 > len) return false;
            path_id = read_u32(data + pos);
            pos += 4;
        }
        if (pos >= len) return false;
        const uint8_t bit_len = data[pos++];
        if (bit_len > max_bits) return false;
        const size_t octets = (static_cast<size_t>(bit_len) + 7u) / 8u;
        if (pos + octets > len) return false;

        ip_stack::IpCidr cidr;
        cidr.network.family = family;
        cidr.network.bytes.fill(0);
        if (octets > 0) {
            std::memcpy(cidr.network.bytes.data(), data + pos, octets);
        }
        cidr.prefix = bit_len;
        const ip_stack::IpCidr canon = canonicalize_cidr(cidr);
        out_prefixes.push_back(canon);
        out_paths.push_back(BgpNlriEntry{path_id, canon});
        pos += octets;
    }
    return true;
}

bool parse_as_path_bytes(const uint8_t* data,
                         size_t len,
                         bool four_byte_asn,
                         std::vector<BgpAsPathSegment>& out) {
    out.clear();
    const size_t asn_width = four_byte_asn ? 4 : 2;
    size_t pos = 0;
    while (pos < len) {
        if (pos + 2 > len) return false;
        const uint8_t seg_type = data[pos];
        const uint8_t seg_count = data[pos + 1];
        pos += 2;
        // Reject RFC 5065 Confederation AS_PATH segment types (3, 4) when not configured for
        // confederations; only RFC 4271 AS_SET (1) and AS_SEQUENCE (2) are valid here.
        if ((seg_type != 1 && seg_type != 2) || seg_count == 0) {
            return false;
        }
        const size_t bytes_needed = static_cast<size_t>(seg_count) * asn_width;
        if (pos + bytes_needed > len) return false;
        BgpAsPathSegment seg;
        seg.segment_type = seg_type;
        seg.asns.reserve(seg_count);
        for (uint8_t i = 0; i < seg_count; ++i) {
            const uint32_t asn =
                four_byte_asn ? read_u32(data + pos) : static_cast<uint32_t>(read_u16(data + pos));
            seg.asns.push_back(asn);
            pos += asn_width;
        }
        out.push_back(std::move(seg));
    }
    return true;
}

size_t total_as_count(const std::vector<BgpAsPathSegment>& segs) noexcept {
    size_t total = 0;
    for (const auto& s : segs) total += s.asns.size();
    return total;
}

std::vector<uint8_t> serialize_as_path(const std::vector<BgpAsPathSegment>& segs,
                                       bool four_byte_asn,
                                       bool* had_unmappable_4byte = nullptr) {
    if (had_unmappable_4byte) *had_unmappable_4byte = false;
    std::vector<uint8_t> out;
    for (const auto& s : segs) {
        size_t idx = 0;
        while (idx < s.asns.size()) {
            const size_t chunk = std::min<size_t>(255, s.asns.size() - idx);
            out.push_back(s.segment_type);
            out.push_back(static_cast<uint8_t>(chunk));
            for (size_t k = 0; k < chunk; ++k) {
                const uint32_t asn = s.asns[idx + k];
                if (four_byte_asn) {
                    push_u32(out, asn);
                } else {
                    if (asn > 65535u) {
                        if (had_unmappable_4byte) *had_unmappable_4byte = true;
                        push_u16(out, kBgpAsTrans);
                    } else {
                        push_u16(out, static_cast<uint16_t>(asn));
                    }
                }
            }
            idx += chunk;
        }
    }
    return out;
}

bool set_nonblock_cloexec(int fd) noexcept {
    const int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return false;
    const int fdfl = ::fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return true;
}

constexpr size_t kMaxSessionTxBufferBytes = 4u * 1024u * 1024u;  // 4 MiB per-peer TX cap
constexpr auto kTcpConnectRetryTimeout = std::chrono::seconds(10);
constexpr uint8_t kBgpCeaseSubcodeCollisionResolution = 7;

void send_raw_tcp_best_effort(int fd, std::span<const uint8_t> bytes) noexcept {
    if (fd < 0 || bytes.empty()) return;
    size_t off = 0;
    while (off < bytes.size()) {
        const ssize_t w = ::send(fd, bytes.data() + off, bytes.size() - off,
#ifdef MSG_NOSIGNAL
                                 MSG_NOSIGNAL
#else
                                 0
#endif
        );
        if (w > 0) {
            off += static_cast<size_t>(w);
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

std::optional<ip_stack::IpAddr> query_local_socket_ip(int fd) noexcept {
    if (fd < 0) return std::nullopt;
    sockaddr_storage local_ss{};
    socklen_t local_len = sizeof(local_ss);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local_ss), &local_len) != 0) {
        return std::nullopt;
    }
    ip_stack::IpAddr lip;
    if (local_ss.ss_family == AF_INET) {
        lip.family = 4;
        std::memcpy(lip.bytes.data(),
                    &reinterpret_cast<sockaddr_in*>(&local_ss)->sin_addr, 4);
        return lip;
    }
    if (local_ss.ss_family == AF_INET6) {
        lip.family = 6;
        std::memcpy(lip.bytes.data(),
                    &reinterpret_cast<sockaddr_in6*>(&local_ss)->sin6_addr, 16);
        return lip;
    }
    return std::nullopt;
}

bool is_link_data_usable(const LinkMetrics& m) noexcept {
    if (!m.data_ready) return false;
    if (m.state == LinkHealthState::Ready) return true;
    if (m.state == LinkHealthState::Recovering && m.active_data_slots > 0) return true;
    return false;
}

// Common JSON helper for LinkNeighborConfig & ExternalNeighborConfig policy keys.
template <typename NeighborCfg>
bool parse_common_neighbor_policy_json(
    const nlohmann::json& j,
    const std::map<std::string, std::vector<RouteMapRule>>& route_maps,
    NeighborCfg& out,
    std::string& error) {
    if (!j.contains("remoteAsn") || !j["remoteAsn"].is_number_unsigned()) {
        error = "neighbor requires unsigned 'remoteAsn'";
        return false;
    }
    const uint64_t rasn = j["remoteAsn"].get<uint64_t>();
    if (rasn == 0 || rasn > 0xFFFFFFFFULL) {
        error = "neighbor 'remoteAsn' must be in 1..4294967295";
        return false;
    }
    out.remote_asn = static_cast<uint32_t>(rasn);

    const bool has_ka = j.contains("keepaliveSec");
    const bool has_ht = j.contains("holdTimeSec");
    if (has_ka || has_ht) {
        out.timers_explicit = true;
        if (has_ka) {
            if (!j["keepaliveSec"].is_number_unsigned() ||
                j["keepaliveSec"].get<uint64_t>() > 65535) {
                error = "invalid neighbor 'keepaliveSec'";
                return false;
            }
            out.keepalive_sec = static_cast<uint16_t>(j["keepaliveSec"].get<uint64_t>());
        }
        if (has_ht) {
            if (!j["holdTimeSec"].is_number_unsigned() ||
                j["holdTimeSec"].get<uint64_t>() > 65535) {
                error = "invalid neighbor 'holdTimeSec'";
                return false;
            }
            out.hold_time_sec = static_cast<uint16_t>(j["holdTimeSec"].get<uint64_t>());
        }
    }

    if (!j.contains("allowInPrefixes") || !j["allowInPrefixes"].is_array()) {
        error = "neighbor requires array 'allowInPrefixes'";
        return false;
    }
    for (const auto& item : j["allowInPrefixes"]) {
        auto rule = PrefixRule::parse(item, &error);
        if (!rule.has_value()) return false;
        out.allow_in_prefixes.push_back(*rule);
    }

    if (!j.contains("allowOutPrefixes") || !j["allowOutPrefixes"].is_array()) {
        error = "neighbor requires array 'allowOutPrefixes'";
        return false;
    }
    for (const auto& item : j["allowOutPrefixes"]) {
        auto rule = PrefixRule::parse(item, &error);
        if (!rule.has_value()) return false;
        out.allow_out_prefixes.push_back(*rule);
    }

    if (j.contains("maxPrefixes")) {
        if (!j["maxPrefixes"].is_number_unsigned()) {
            error = "invalid 'maxPrefixes'";
            return false;
        }
        const uint64_t mp = j["maxPrefixes"].get<uint64_t>();
        if (mp > 0xFFFFFFFFULL) {
            error = "'maxPrefixes' exceeds uint32 range";
            return false;
        }
        out.max_prefixes = static_cast<uint32_t>(mp);
    }
    if (j.contains("localPref")) {
        if (!j["localPref"].is_number_unsigned()) {
            error = "invalid 'localPref'";
            return false;
        }
        const uint64_t lp = j["localPref"].get<uint64_t>();
        if (lp > 0xFFFFFFFFULL) {
            error = "'localPref' exceeds uint32 range";
            return false;
        }
        out.local_pref = static_cast<uint32_t>(lp);
        out.local_pref_explicit = true;
    }
    if (j.contains("localRole")) {
        if (!j["localRole"].is_string()) {
            error = "'localRole' must be a string";
            return false;
        }
        auto role = parse_bgp_role(j["localRole"].get<std::string>());
        if (!role.has_value()) {
            error = "invalid 'localRole' (expected provider, rs, rs-client, customer, or peer)";
            return false;
        }
        out.local_role = *role;
        if (!out.local_pref_explicit) {
            out.local_pref = default_local_pref_for_role(*role);
        }
    }
    if (j.contains("strictRole")) {
        if (!j["strictRole"].is_boolean()) {
            error = "invalid 'strictRole'";
            return false;
        }
        out.strict_role = j["strictRole"].get<bool>();
    }
    if (j.contains("routeReflectorClient")) {
        if (!j["routeReflectorClient"].is_boolean()) {
            error = "invalid 'routeReflectorClient'";
            return false;
        }
        out.route_reflector_client = j["routeReflectorClient"].get<bool>();
    }
    if (j.contains("addPath")) {
        if (!j["addPath"].is_string()) {
            error = "'addPath' must be a string";
            return false;
        }
        auto ap = parse_bgp_add_path_mode(j["addPath"].get<std::string>());
        if (!ap.has_value()) {
            error = "invalid 'addPath' (expected none, receive, send, or both)";
            return false;
        }
        out.add_path = *ap;
    }
    if (j.contains("addPathMax")) {
        if (!j["addPathMax"].is_number_unsigned()) {
            error = "invalid 'addPathMax'";
            return false;
        }
        const uint64_t apm = j["addPathMax"].get<uint64_t>();
        if (apm < 1 || apm > 64) {
            error = "'addPathMax' must be in 1..64";
            return false;
        }
        out.add_path_max = static_cast<uint32_t>(apm);
    }
    if (j.contains("importPolicy")) {
        if (!resolve_neighbor_policy_json(j["importPolicy"], route_maps,
                                          out.import_policy, error)) {
            return false;
        }
    }
    if (j.contains("exportPolicy")) {
        if (!resolve_neighbor_policy_json(j["exportPolicy"], route_maps,
                                          out.export_policy, error)) {
            return false;
        }
    }
    if (j.contains("aigp")) {
        if (!j["aigp"].is_boolean()) {
            error = "invalid 'aigp'";
            return false;
        }
        out.aigp = j["aigp"].get<bool>();
    }
    if (j.contains("telemetryRouting")) {
        if (!j["telemetryRouting"].is_boolean()) {
            error = "invalid 'telemetryRouting'";
            return false;
        }
        out.telemetry_routing = j["telemetryRouting"].get<bool>();
    }
    if (j.contains("strictRpf")) {
        if (!j["strictRpf"].is_boolean()) {
            error = "invalid 'strictRpf'";
            return false;
        }
        out.strict_rpf = j["strictRpf"].get<bool>();
    }
    if (j.contains("linkCostUs")) {
        if (!j["linkCostUs"].is_number_unsigned()) {
            error = "invalid 'linkCostUs'";
            return false;
        }
        out.link_cost_us = j["linkCostUs"].get<uint64_t>();
    }
    if (j.contains("nextHopV4")) {
        if (!j["nextHopV4"].is_string()) {
            error = "'nextHopV4' must be a string";
            return false;
        }
        auto ip = ip_stack::IpAddr::parse(j["nextHopV4"].get<std::string>());
        if (!ip.has_value() || !ip->is_v4()) {
            error = "invalid IPv4 address in 'nextHopV4'";
            return false;
        }
        out.next_hop_v4 = *ip;
    }
    if (j.contains("nextHopV6")) {
        if (!j["nextHopV6"].is_string()) {
            error = "'nextHopV6' must be a string";
            return false;
        }
        auto ip = ip_stack::IpAddr::parse(j["nextHopV6"].get<std::string>());
        if (!ip.has_value() || !ip->is_v6()) {
            error = "invalid IPv6 address in 'nextHopV6'";
            return false;
        }
        out.next_hop_v6 = *ip;
    }
    return true;
}

}  // namespace

// ---------------------------------------------- RouterConfig JSON & Check ---

std::optional<RouterConfig> RouterConfig::from_json(const nlohmann::json& j, std::string& error) {
    if (!j.is_object()) {
        error = "'bgp' configuration must be a JSON object";
        return std::nullopt;
    }
    static const std::set<std::string> kAllowedTopKeys = {
        "asn", "routerId", "maxPaths", "tun", "networks", "routeMaps",
        "listen", "listenPort", "neighbors", "externalNeighbors",
    };
    for (auto it = j.begin(); it != j.end(); ++it) {
        if (kAllowedTopKeys.count(it.key()) == 0) {
            error = "unknown key in 'bgp': " + it.key();
            return std::nullopt;
        }
    }

    RouterConfig cfg;
    if (!j.contains("asn") || !j["asn"].is_number_unsigned()) {
        error = "'bgp.asn' is required and must be an unsigned integer";
        return std::nullopt;
    }
    const uint64_t asn64 = j["asn"].get<uint64_t>();
    if (asn64 == 0 || asn64 > 0xFFFFFFFFULL) {
        error = "'bgp.asn' out of range";
        return std::nullopt;
    }
    cfg.asn = static_cast<uint32_t>(asn64);

    if (!j.contains("routerId") || !j["routerId"].is_string()) {
        error = "'bgp.routerId' is required and must be an IPv4 string";
        return std::nullopt;
    }
    auto rid = ip_stack::IpAddr::parse(j["routerId"].get<std::string>());
    if (!rid.has_value() || !rid->is_v4()) {
        error = "'bgp.routerId' must be a valid IPv4 address";
        return std::nullopt;
    }
    cfg.router_id = *rid;

    if (j.contains("maxPaths")) {
        if (!j["maxPaths"].is_number_unsigned()) {
            error = "'bgp.maxPaths' must be an unsigned integer";
            return std::nullopt;
        }
        const uint64_t mp = j["maxPaths"].get<uint64_t>();
        if (mp < 1 || mp > 64) {
            error = "'bgp.maxPaths' must be in 1..64";
            return std::nullopt;
        }
        cfg.max_paths = static_cast<uint32_t>(mp);
    }

    if (j.contains("routeMaps")) {
        if (!j["routeMaps"].is_object()) {
            error = "'bgp.routeMaps' must be a JSON object";
            return std::nullopt;
        }
        for (auto it = j["routeMaps"].begin(); it != j["routeMaps"].end(); ++it) {
            if (it.key().empty()) {
                error = "'bgp.routeMaps' name must not be empty";
                return std::nullopt;
            }
            std::vector<RouteMapRule> rules;
            if (!parse_route_map_rule_array(it.value(), rules, error)) {
                return std::nullopt;
            }
            cfg.route_maps[it.key()] = std::move(rules);
        }
    }

    if (j.contains("tun")) {
        const auto& jt = j["tun"];
        if (!jt.is_object()) {
            error = "'bgp.tun' must be a JSON object";
            return std::nullopt;
        }
        static const std::set<std::string> kAllowedTunKeys = {"enabled", "name", "addresses", "mtu"};
        for (auto it = jt.begin(); it != jt.end(); ++it) {
            if (kAllowedTunKeys.count(it.key()) == 0) {
                error = "unknown key in 'bgp.tun': " + it.key();
                return std::nullopt;
            }
        }
        if (jt.contains("enabled")) {
            if (!jt["enabled"].is_boolean()) {
                error = "'bgp.tun.enabled' must be a boolean";
                return std::nullopt;
            }
            cfg.tun.enabled = jt["enabled"].get<bool>();
        }
        if (jt.contains("name")) {
            if (!jt["name"].is_string()) {
                error = "'bgp.tun.name' must be a string";
                return std::nullopt;
            }
            cfg.tun.name = jt["name"].get<std::string>();
        }
        if (jt.contains("mtu")) {
            if (!jt["mtu"].is_number_unsigned()) {
                error = "'bgp.tun.mtu' must be an integer";
                return std::nullopt;
            }
            const uint64_t m = jt["mtu"].get<uint64_t>();
            if (m < 1280 || m > 9000) {
                error = "'bgp.tun.mtu' must be in 1280..9000";
                return std::nullopt;
            }
            cfg.tun.mtu = static_cast<uint16_t>(m);
        }
        if (jt.contains("addresses")) {
            if (!jt["addresses"].is_array()) {
                error = "'bgp.tun.addresses' must be an array";
                return std::nullopt;
            }
            for (const auto& item : jt["addresses"]) {
                if (!item.is_string()) {
                    error = "'bgp.tun.addresses' items must be CIDR strings";
                    return std::nullopt;
                }
                auto ic = parse_interface_cidr(item.get<std::string>(), &error);
                if (!ic.has_value()) return std::nullopt;
                cfg.tun.addresses.push_back(*ic);
            }
        }
    }

    if (j.contains("networks")) {
        if (!j["networks"].is_array()) {
            error = "'bgp.networks' must be an array";
            return std::nullopt;
        }
        for (const auto& item : j["networks"]) {
            if (!item.is_string()) {
                error = "'bgp.networks' items must be CIDR strings";
                return std::nullopt;
            }
            auto net = parse_strict_cidr(item.get<std::string>(), &error);
            if (!net.has_value()) return std::nullopt;
            cfg.networks.push_back(*net);
        }
    }

    if (j.contains("listen")) {
        if (!j["listen"].is_string() || j["listen"].get<std::string>().empty()) {
            error = "'bgp.listen' must be a non-empty IP literal string";
            return std::nullopt;
        }
        cfg.listen = j["listen"].get<std::string>();
    }
    if (j.contains("listenPort")) {
        if (!j["listenPort"].is_number_unsigned() ||
            j["listenPort"].get<uint64_t>() > 65535) {
            error = "invalid 'bgp.listenPort'";
            return std::nullopt;
        }
        cfg.listen_port = static_cast<uint16_t>(j["listenPort"].get<uint64_t>());
    }

    static const std::set<std::string> kCommonNeighborKeys = {
        "remoteAsn", "keepaliveSec", "holdTimeSec", "allowInPrefixes", "allowOutPrefixes",
        "maxPrefixes", "localPref", "localRole", "strictRole", "routeReflectorClient",
        "addPath", "addPathMax", "importPolicy", "exportPolicy",
        "aigp", "telemetryRouting", "strictRpf", "linkCostUs", "nextHopV4", "nextHopV6",
    };

    if (j.contains("neighbors")) {
        if (!j["neighbors"].is_array()) {
            error = "'bgp.neighbors' must be an array";
            return std::nullopt;
        }
        for (const auto& jn : j["neighbors"]) {
            if (!jn.is_object()) {
                error = "'bgp.neighbors' entry must be an object";
                return std::nullopt;
            }
            for (auto it = jn.begin(); it != jn.end(); ++it) {
                if (it.key() != "link" && kCommonNeighborKeys.count(it.key()) == 0) {
                    error = "unknown key in 'bgp.neighbors': " + it.key();
                    return std::nullopt;
                }
            }
            if (!jn.contains("link") || !jn["link"].is_string() ||
                jn["link"].get<std::string>().empty()) {
                error = "neighbor entry requires non-empty string 'link'";
                return std::nullopt;
            }
            LinkNeighborConfig lnc;
            lnc.link = jn["link"].get<std::string>();
            if (!parse_common_neighbor_policy_json(jn, cfg.route_maps, lnc, error)) {
                return std::nullopt;
            }
            cfg.neighbors.push_back(std::move(lnc));
        }
    }

    if (j.contains("externalNeighbors")) {
        if (!j["externalNeighbors"].is_array()) {
            error = "'bgp.externalNeighbors' must be an array";
            return std::nullopt;
        }
        for (const auto& je : j["externalNeighbors"]) {
            if (!je.is_object()) {
                error = "'bgp.externalNeighbors' entry must be an object";
                return std::nullopt;
            }
            for (auto it = je.begin(); it != je.end(); ++it) {
                if (it.key() != "address" && it.key() != "port" &&
                    it.key() != "passive" && kCommonNeighborKeys.count(it.key()) == 0) {
                    error = "unknown key in 'bgp.externalNeighbors': " + it.key();
                    return std::nullopt;
                }
            }
            if (!je.contains("address") || !je["address"].is_string()) {
                error = "external neighbor requires string 'address'";
                return std::nullopt;
            }
            ExternalNeighborConfig enc;
            enc.address = je["address"].get<std::string>();
            if (je.contains("port")) {
                if (!je["port"].is_number_unsigned() ||
                    je["port"].get<uint64_t>() == 0 ||
                    je["port"].get<uint64_t>() > 65535) {
                    error = "external neighbor 'port' must be in 1..65535";
                    return std::nullopt;
                }
                enc.port = static_cast<uint16_t>(je["port"].get<uint64_t>());
            }
            if (je.contains("passive")) {
                if (!je["passive"].is_boolean()) {
                    error = "external neighbor 'passive' must be a boolean";
                    return std::nullopt;
                }
                enc.passive = je["passive"].get<bool>();
            }
            if (!parse_common_neighbor_policy_json(je, cfg.route_maps, enc, error)) {
                return std::nullopt;
            }
            cfg.external_neighbors.push_back(std::move(enc));
        }
    }

    if (!validate_router_config(cfg, error)) return std::nullopt;
    return cfg;
}

bool validate_router_config(const RouterConfig& cfg, std::string& error) {
    if (cfg.asn == 0) {
        error = "BGP 'asn' must be nonzero";
        return false;
    }
    if (!cfg.router_id.is_v4() ||
        cfg.router_id.to_v4_host_u32() == 0 ||
        is_multicast_or_broadcast_addr(cfg.router_id)) {
        error = "BGP 'routerId' must be a valid nonzero unicast IPv4 identifier";
        return false;
    }
    if (cfg.max_paths < 1 || cfg.max_paths > 64) {
        error = "BGP 'maxPaths' must be in 1..64";
        return false;
    }
    if (cfg.tun.mtu < 1280 || cfg.tun.mtu > 9000) {
        error = "BGP 'tun.mtu' must be in 1280..9000";
        return false;
    }
    for (const auto& addr : cfg.tun.addresses) {
        if (!addr.network.valid() || is_unspecified_addr(addr.network) ||
            is_multicast_or_broadcast_addr(addr.network) ||
            is_loopback_addr(addr.network)) {
            error = "invalid TUN interface address";
            return false;
        }
    }
    for (const auto& net : cfg.networks) {
        if (!net.network.valid() || is_bogon_or_reserved_nlri(net)) {
            error = "BGP 'networks' contains invalid or reserved bogon CIDR";
            return false;
        }
    }
    if (cfg.listen.has_value()) {
        auto lip = ip_stack::IpAddr::parse(*cfg.listen);
        if (!lip.has_value()) {
            error = "BGP 'listen' must be a literal IPv4 or IPv6 address";
            return false;
        }
    }

    auto check_neighbor_common = [&](const auto& n, const std::string& label) -> bool {
        if (n.remote_asn == 0) {
            error = label + ": 'remoteAsn' must be nonzero";
            return false;
        }
        if (n.hold_time_sec != 0 && n.hold_time_sec < 3) {
            error = label + ": 'holdTimeSec' must be 0 or >= 3";
            return false;
        }
        if (n.hold_time_sec > 0 && (n.keepalive_sec == 0 || n.keepalive_sec >= n.hold_time_sec)) {
            error = label + ": 'keepaliveSec' must be > 0 and < 'holdTimeSec'";
            return false;
        }
        if (n.telemetry_routing && !n.aigp) {
            error = label + ": 'telemetryRouting' requires 'aigp' to be enabled";
            return false;
        }
        if (n.route_reflector_client && n.remote_asn != cfg.asn) {
            error = label + ": 'routeReflectorClient' requires an iBGP neighbor (same ASN)";
            return false;
        }
        if (n.local_role.has_value()) {
            if (!bgp_role_from_wire(static_cast<uint8_t>(*n.local_role)).has_value()) {
                error = label + ": invalid 'localRole'";
                return false;
            }
            if (n.remote_asn == cfg.asn) {
                error = label + ": 'localRole' requires an eBGP neighbor (remoteAsn != asn)";
                return false;
            }
        }
        if (n.strict_role && !n.local_role.has_value()) {
            error = label + ": 'strictRole' requires 'localRole'";
            return false;
        }
        if (static_cast<uint8_t>(n.add_path) > 3) {
            error = label + ": invalid 'addPath' mode";
            return false;
        }
        if (n.add_path_max < 1 || n.add_path_max > 64) {
            error = label + ": 'addPathMax' must be in 1..64";
            return false;
        }
        if (n.next_hop_v4.has_value() &&
            (!n.next_hop_v4->is_v4() || is_invalid_bgp_next_hop_addr(*n.next_hop_v4))) {
            error = label + ": invalid 'nextHopV4'";
            return false;
        }
        if (n.next_hop_v6.has_value() &&
            (!n.next_hop_v6->is_v6() || is_invalid_bgp_next_hop_addr(*n.next_hop_v6))) {
            error = label + ": invalid 'nextHopV6'";
            return false;
        }
        return true;
    };

    std::set<std::string> seen_links;
    for (const auto& n : cfg.neighbors) {
        if (n.link.empty()) {
            error = "link neighbor requires non-empty 'link' name";
            return false;
        }
        if (!seen_links.insert(n.link).second) {
            error = "duplicate BGP neighbor for link '" + n.link + "'";
            return false;
        }
        if (!check_neighbor_common(n, "link neighbor '" + n.link + "'")) return false;
    }

    std::set<ip_stack::IpAddr> seen_ext_ips;
    for (const auto& ext : cfg.external_neighbors) {
        auto ip = ip_stack::IpAddr::parse(ext.address);
        if (!ip.has_value() || is_unspecified_addr(*ip) || is_multicast_or_broadcast_addr(*ip)) {
            error = "external neighbor requires literal unicast IP address: " + ext.address;
            return false;
        }
        if (ext.port == 0) {
            error = "external neighbor 'port' must be nonzero";
            return false;
        }
        if (!seen_ext_ips.insert(*ip).second) {
            error = "duplicate external BGP neighbor address: " + ext.address;
            return false;
        }
        if (ext.passive && !cfg.listen.has_value()) {
            error = "passive external BGP neighbor requires 'bgp.listen' address";
            return false;
        }
        if (!check_neighbor_common(ext, "external neighbor '" + ext.address + "'")) return false;
    }
    return true;
}

// ------------------------------------------------------------ Wire Codec ---

uint32_t compute_as_path_length(const std::vector<BgpAsPathSegment>& segments) noexcept {
    uint32_t len = 0;
    for (const auto& seg : segments) {
        if (seg.segment_type == 1 || seg.segment_type == 4) {  // AS_SET / AS_CONFED_SET
            if (!seg.asns.empty()) len += 1;
        } else if (seg.segment_type == 2 || seg.segment_type == 3) {  // AS_SEQUENCE / CONFED_SEQ
            len += static_cast<uint32_t>(seg.asns.size());
        }
    }
    return len;
}

bool as_path_contains(const std::vector<BgpAsPathSegment>& segments,
                      uint32_t target_asn) noexcept {
    for (const auto& seg : segments) {
        for (uint32_t asn : seg.asns) {
            if (asn == target_asn) return true;
        }
    }
    return false;
}

std::optional<uint32_t> first_neighbor_as(const std::vector<BgpAsPathSegment>& segments) noexcept {
    for (const auto& seg : segments) {
        if (seg.asns.empty()) continue;
        if (seg.segment_type == 2) {
            return seg.asns.front();
        }
        return std::nullopt;
    }
    return std::nullopt;
}

std::optional<BgpFrameHeader> peek_bgp_frame_header(std::span<const uint8_t> buf,
                                                    bool extended_message_enabled,
                                                    BgpErrorCode& err_code,
                                                    uint8_t& err_subcode,
                                                    std::vector<uint8_t>& err_data) {
    err_data.clear();
    if (buf.size() < kBgpHeaderSize) return std::nullopt;

    for (size_t i = 0; i < 16; ++i) {
        if (buf[i] != 0xFFu) {
            err_code = BgpErrorCode::MessageHeaderError;
            err_subcode = 1;  // Connection Not Synchronized
            return std::nullopt;
        }
    }

    const uint16_t msg_len = read_u16(buf.data() + 16);
    const uint8_t raw_type = buf[18];

    if (raw_type < 1 || raw_type > 4) {
        err_code = BgpErrorCode::MessageHeaderError;
        err_subcode = 3;  // Bad Message Type
        err_data = {raw_type};
        return std::nullopt;
    }

    const auto type = static_cast<BgpMessageType>(raw_type);
    const uint16_t max_len =
        (type == BgpMessageType::Open || !extended_message_enabled)
            ? kBgpStandardMaxMessage
            : kBgpExtendedMaxMessage;

    bool len_ok = (msg_len >= kBgpHeaderSize && msg_len <= max_len);
    if (type == BgpMessageType::Open && msg_len < 29) len_ok = false;
    if (type == BgpMessageType::Update && msg_len < 23) len_ok = false;
    if (type == BgpMessageType::Notification && msg_len < 21) len_ok = false;
    if (type == BgpMessageType::Keepalive && msg_len != 19) len_ok = false;

    if (!len_ok) {
        err_code = BgpErrorCode::MessageHeaderError;
        err_subcode = 2;  // Bad Message Length
        push_u16(err_data, msg_len);
        return std::nullopt;
    }

    return BgpFrameHeader{msg_len, type};
}

std::vector<uint8_t> encode_bgp_open(const BgpOpenMessage& open) {
    std::vector<uint8_t> caps;
    auto add_cap = [&](uint8_t code, std::span<const uint8_t> val) {
        caps.push_back(code);
        caps.push_back(static_cast<uint8_t>(val.size()));
        caps.insert(caps.end(), val.begin(), val.end());
    };

    if (open.capabilities.mp_ipv4_unicast) {
        const uint8_t v[4] = {0x00, 0x01, 0x00, 0x01};
        add_cap(kCapMpBgp, v);
    }
    if (open.capabilities.mp_ipv6_unicast) {
        const uint8_t v[4] = {0x00, 0x02, 0x00, 0x01};
        add_cap(kCapMpBgp, v);
    }
    if (open.capabilities.ext_nexthop_ipv4_via_ipv6) {
        // RFC 8950 §3: 2-octet NLRI AFI=1, 2-octet NLRI SAFI=1, 2-octet NH AFI=2 (6 octets).
        const uint8_t v[6] = {0x00, 0x01, 0x00, 0x01, 0x00, 0x02};
        add_cap(kCapExtendedNextHop, v);
    }
    if (open.capabilities.extended_message) {
        add_cap(kCapExtendedMessage, {});
    }
    if (open.capabilities.bgp_role.has_value()) {
        const uint8_t v[1] = {static_cast<uint8_t>(*open.capabilities.bgp_role)};
        add_cap(kCapBgpRole, v);
    } else if (open.capabilities.bgp_role_raw.has_value()) {
        const uint8_t v[1] = {*open.capabilities.bgp_role_raw};
        add_cap(kCapBgpRole, v);
    }
    if (open.capabilities.four_octet_asn.has_value()) {
        std::vector<uint8_t> v;
        push_u32(v, *open.capabilities.four_octet_asn);
        add_cap(kCapFourOctetAsn, v);
    }
    if (open.capabilities.add_path_ipv4 != BgpAddPathMode::None ||
        open.capabilities.add_path_ipv6 != BgpAddPathMode::None) {
        // RFC 7911 §4: advertise multiple <AFI, SAFI, Send/Receive> tuples in one Cap 69 instance.
        std::vector<uint8_t> ap;
        if (open.capabilities.add_path_ipv4 != BgpAddPathMode::None) {
            push_u16(ap, kAfiIpv4);
            ap.push_back(kSafiUnicast);
            ap.push_back(static_cast<uint8_t>(open.capabilities.add_path_ipv4));
        }
        if (open.capabilities.add_path_ipv6 != BgpAddPathMode::None) {
            push_u16(ap, kAfiIpv6);
            ap.push_back(kSafiUnicast);
            ap.push_back(static_cast<uint8_t>(open.capabilities.add_path_ipv6));
        }
        add_cap(kCapAddPath, ap);
    }
    if (open.capabilities.link_local_nexthop) {
        add_cap(kCapLinkLocalNextHop, {});
    }

    std::vector<uint8_t> opt_params;
    if (!caps.empty()) {
        opt_params.push_back(2);  // Capability Optional Parameter (RFC 5492)
        opt_params.push_back(static_cast<uint8_t>(caps.size()));
        opt_params.insert(opt_params.end(), caps.begin(), caps.end());
    }

    const uint32_t eff_asn = open.effective_asn();
    const uint16_t hdr_as =
        (open.my_as_2byte != 0)
            ? open.my_as_2byte
            : (eff_asn > 65535u ? kBgpAsTrans : static_cast<uint16_t>(eff_asn));

    std::vector<uint8_t> body;
    body.reserve(10 + opt_params.size());
    body.push_back(open.version);
    push_u16(body, hdr_as);
    push_u16(body, open.hold_time_sec);
    body.insert(body.end(), open.bgp_identifier.bytes.begin(),
                open.bgp_identifier.bytes.begin() + 4);
    body.push_back(static_cast<uint8_t>(opt_params.size()));
    body.insert(body.end(), opt_params.begin(), opt_params.end());

    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize + body.size());
    append_bgp_header(out, BgpMessageType::Open, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::optional<BgpOpenMessage> decode_bgp_open(std::span<const uint8_t> frame,
                                              BgpErrorCode& err_code,
                                              uint8_t& err_subcode,
                                              std::vector<uint8_t>& err_data,
                                              std::string* diag) {
    err_data.clear();
    auto hdr = peek_bgp_frame_header(frame, /*extended_message_enabled=*/false,
                                     err_code, err_subcode, err_data);
    if (!hdr.has_value()) {
        if (diag) *diag = "invalid BGP header on OPEN";
        return std::nullopt;
    }
    if (hdr->type != BgpMessageType::Open || frame.size() != hdr->length) {
        err_code = BgpErrorCode::MessageHeaderError;
        err_subcode = 2;
        if (diag) *diag = "unexpected message type or truncated OPEN";
        return std::nullopt;
    }

    const uint8_t* body = frame.data() + kBgpHeaderSize;
    const size_t body_len = frame.size() - kBgpHeaderSize;

    BgpOpenMessage out;
    out.capabilities.mp_ipv4_unicast = false;
    out.capabilities.mp_ipv6_unicast = false;
    out.capabilities.ext_nexthop_ipv4_via_ipv6 = false;
    out.capabilities.extended_message = false;
    out.capabilities.bgp_role = std::nullopt;
    out.capabilities.bgp_role_raw = std::nullopt;
    out.capabilities.four_octet_asn = std::nullopt;
    out.capabilities.add_path_ipv4 = BgpAddPathMode::None;
    out.capabilities.add_path_ipv6 = BgpAddPathMode::None;
    out.capabilities.link_local_nexthop = false;

    out.version = body[0];
    if (out.version != kBgpVersion) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 1;  // Unsupported Version Number
        push_u16(err_data, kBgpVersion);
        if (diag) *diag = "unsupported BGP version";
        return std::nullopt;
    }

    out.my_as_2byte = read_u16(body + 1);
    out.hold_time_sec = read_u16(body + 3);
    if (out.hold_time_sec == 1 || out.hold_time_sec == 2) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 6;  // Unacceptable Hold Time
        if (diag) *diag = "unacceptable BGP HoldTime (1 or 2)";
        return std::nullopt;
    }

    out.bgp_identifier.family = 4;
    out.bgp_identifier.bytes.fill(0);
    std::memcpy(out.bgp_identifier.bytes.data(), body + 5, 4);
    if (out.bgp_identifier.to_v4_host_u32() == 0 ||
        is_multicast_or_broadcast_addr(out.bgp_identifier)) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 3;  // Bad BGP Identifier
        if (diag) *diag = "invalid BGP Identifier in OPEN";
        return std::nullopt;
    }

    const size_t opt_len = body[9];
    if (10 + opt_len != body_len) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 0;  // Unspecific OPEN error (malformed Optional Parameters)
        if (diag) *diag = "OPEN Optional Parameters length mismatch";
        return std::nullopt;
    }

    size_t pos = 10;
    while (pos < body_len) {
        if (pos + 2 > body_len) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 0;
            return std::nullopt;
        }
        const uint8_t param_type = body[pos];
        const uint8_t param_len = body[pos + 1];
        pos += 2;
        if (pos + param_len > body_len) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 0;
            return std::nullopt;
        }
        if (param_type != 2) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 4;  // Unsupported Optional Parameter
            return std::nullopt;
        }
        size_t cpos = 0;
        const uint8_t* cbuf = body + pos;
        while (cpos < param_len) {
            if (cpos + 2 > param_len) {
                err_code = BgpErrorCode::OpenMessageError;
                err_subcode = 0;
                return std::nullopt;
            }
            const uint8_t cap_code = cbuf[cpos];
            const uint8_t cap_len = cbuf[cpos + 1];
            cpos += 2;
            if (cpos + cap_len > param_len) {
                err_code = BgpErrorCode::OpenMessageError;
                err_subcode = 0;
                return std::nullopt;
            }
            const uint8_t* cval = cbuf + cpos;
            if (cap_code == kCapMpBgp) {
                if (cap_len != 4) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                const uint16_t afi = read_u16(cval);
                const uint8_t safi = cval[3];
                if (afi == kAfiIpv4 && safi == kSafiUnicast) {
                    out.capabilities.mp_ipv4_unicast = true;
                } else if (afi == kAfiIpv6 && safi == kSafiUnicast) {
                    out.capabilities.mp_ipv6_unicast = true;
                }
            } else if (cap_code == kCapExtendedNextHop) {
                if (cap_len % 6 != 0) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                for (size_t off = 0; off < cap_len; off += 6) {
                    const uint16_t nlri_afi = read_u16(cval + off);
                    const uint16_t nlri_safi = read_u16(cval + off + 2);
                    const uint16_t nh_afi = read_u16(cval + off + 4);
                    if (nlri_afi == kAfiIpv4 &&
                        (nlri_safi == kSafiUnicast || (nlri_safi & 0xFFu) == kSafiUnicast) &&
                        nh_afi == kAfiIpv6) {
                        out.capabilities.ext_nexthop_ipv4_via_ipv6 = true;
                    }
                }
            } else if (cap_code == kCapExtendedMessage) {
                if (cap_len != 0) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                out.capabilities.extended_message = true;
            } else if (cap_code == kCapBgpRole) {
                if (cap_len != 1) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    if (diag) *diag = "OPEN BGP Role capability must have length 1";
                    return std::nullopt;
                }
                const uint8_t raw_role = cval[0];
                if (out.capabilities.bgp_role_raw.has_value() &&
                    *out.capabilities.bgp_role_raw != raw_role) {
                    // RFC 9234 §4.2: multiple BGP Role capabilities with differing values
                    // MUST be rejected with Role Mismatch Notification (code 2, subcode 11).
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = kBgpOpenSubcodeRoleMismatch;
                    if (diag) *diag = "OPEN carries conflicting BGP Role capabilities";
                    return std::nullopt;
                }
                out.capabilities.bgp_role_raw = raw_role;
                out.capabilities.bgp_role = bgp_role_from_wire(raw_role);
            } else if (cap_code == kCapFourOctetAsn) {
                if (cap_len != 4) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                out.capabilities.four_octet_asn = read_u32(cval);
            } else if (cap_code == kCapAddPath) {
                // RFC 7911 §4: multiples of 4-octet <AFI(2), SAFI(1), Send/Receive(1)> tuples.
                if ((cap_len % 4) != 0) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    if (diag) *diag = "OPEN ADD-PATH capability length must be a multiple of 4";
                    return std::nullopt;
                }
                for (size_t off = 0; off < cap_len; off += 4) {
                    const uint16_t afi = read_u16(cval + off);
                    const uint8_t safi = cval[off + 2];
                    const auto mode = bgp_add_path_mode_from_wire(cval[off + 3]);
                    // RFC 7911 §4: unknown Send/Receive values outside 1..3 SHOULD be ignored.
                    if (!mode.has_value() || safi != kSafiUnicast) continue;
                    if (afi == kAfiIpv4) {
                        out.capabilities.add_path_ipv4 = *mode;
                    } else if (afi == kAfiIpv6) {
                        out.capabilities.add_path_ipv6 = *mode;
                    }
                }
            } else if (cap_code == kCapLinkLocalNextHop) {
                if (cap_len != 0) {
                    err_code = BgpErrorCode::OpenMessageError;
                    err_subcode = 0;
                    return std::nullopt;
                }
                out.capabilities.link_local_nexthop = true;
            }
            cpos += cap_len;
        }
        pos += param_len;
    }

    if (out.effective_asn() == 0) {
        err_code = BgpErrorCode::OpenMessageError;
        err_subcode = 2;  // Bad Peer AS
        if (diag) *diag = "OPEN carries zero Peer AS";
        return std::nullopt;
    }
    if (out.capabilities.four_octet_asn.has_value()) {
        const uint32_t as4 = *out.capabilities.four_octet_asn;
        if (as4 <= 65535u && out.my_as_2byte != as4) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 2;
            if (diag) *diag = "OPEN 2-byte AS disagrees with Capability 65 4-octet AS";
            return std::nullopt;
        }
        if (as4 > 65535u && out.my_as_2byte != kBgpAsTrans) {
            err_code = BgpErrorCode::OpenMessageError;
            err_subcode = 2;
            if (diag) *diag = "OPEN 4-octet AS > 65535 requires AS_TRANS (23456) in 2-byte field";
            return std::nullopt;
        }
    }
    return out;
}

std::vector<uint8_t> encode_bgp_keepalive() {
    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize);
    append_bgp_header(out, BgpMessageType::Keepalive, 0);
    return out;
}

std::vector<uint8_t> encode_bgp_notification(BgpErrorCode code,
                                             uint8_t subcode,
                                             std::span<const uint8_t> data) {
    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize + 2 + data.size());
    append_bgp_header(out, BgpMessageType::Notification, 2 + data.size());
    out.push_back(static_cast<uint8_t>(code));
    out.push_back(subcode);
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

std::vector<uint8_t> encode_bgp_update(const std::vector<ip_stack::IpCidr>& classic_withdrawn_v4,
                                       const std::vector<ip_stack::IpCidr>& mp_unreach,
                                       uint16_t mp_unreach_afi,
                                       const BgpUpdateAttributes& attrs,
                                       const std::vector<ip_stack::IpCidr>& classic_nlri_v4,
                                       const BgpSessionEncodeParams& params) {
    std::vector<uint8_t> withdrawn_bytes;
    for (const auto& p : classic_withdrawn_v4) {
        if (p.network.is_v4()) {
            encode_nlri_entry(withdrawn_bytes, p, params.add_path_ipv4, attrs.nlri_path_id);
        }
    }

    const bool has_mp_reach = !attrs.mp_reach_paths.empty() || !attrs.mp_reach_nlri.empty();
    const bool has_reachable = !classic_nlri_v4.empty() || has_mp_reach;

    std::vector<uint8_t> attr_bytes;
    if (has_reachable) {
        // 1. ORIGIN (Well-known Mandatory, flags = 0x40)
        const uint8_t origin_val[1] = {attrs.origin};
        append_attr(attr_bytes, kAttrFlagTransitive, kAttrOrigin, origin_val);

        // 2. AS_PATH (+ RFC 6793 AS4_PATH when speaking to a 2-octet peer with >65535 ASNs)
        bool needed_as4 = false;
        const auto as_bytes = serialize_as_path(attrs.as_path, params.four_byte_asn, &needed_as4);
        append_attr(attr_bytes, kAttrFlagTransitive, kAttrAsPath, as_bytes);

        // 3. NEXT_HOP (for classic IPv4 NLRI)
        if (!classic_nlri_v4.empty() && attrs.next_hop_v4.has_value() &&
            attrs.next_hop_v4->is_v4()) {
            append_attr(attr_bytes, kAttrFlagTransitive, kAttrNextHop,
                        std::span<const uint8_t>(attrs.next_hop_v4->bytes.data(), 4));
        }

        // 4. MED (Optional Non-transitive = 0x80)
        if (attrs.med.has_value()) {
            std::vector<uint8_t> v;
            push_u32(v, *attrs.med);
            append_attr(attr_bytes, kAttrFlagOptional, kAttrMed, v);
        }

        // 5. LOCAL_PREF (Well-known on iBGP only, flags = 0x40)
        if (!params.is_ebgp) {
            std::vector<uint8_t> v;
            push_u32(v, attrs.local_pref.value_or(100));
            append_attr(attr_bytes, kAttrFlagTransitive, kAttrLocalPref, v);
        }

        // 6. ATOMIC_AGGREGATE
        if (attrs.atomic_aggregate) {
            append_attr(attr_bytes, kAttrFlagTransitive, kAttrAtomicAggregate, {});
        }

        // 7. AGGREGATOR (+ AS4_AGGREGATOR if 2-byte session & ASN > 65535)
        if (attrs.aggregator.has_value() && attrs.aggregator->second.is_v4()) {
            const uint32_t agg_asn = attrs.aggregator->first;
            const auto& agg_ip = attrs.aggregator->second;
            std::vector<uint8_t> v;
            if (params.four_byte_asn) {
                push_u32(v, agg_asn);
            } else {
                push_u16(v, agg_asn > 65535u ? kBgpAsTrans : static_cast<uint16_t>(agg_asn));
            }
            v.insert(v.end(), agg_ip.bytes.begin(), agg_ip.bytes.begin() + 4);
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive, kAttrAggregator, v);

            if (!params.four_byte_asn && agg_asn > 65535u) {
                std::vector<uint8_t> v4;
                push_u32(v4, agg_asn);
                v4.insert(v4.end(), agg_ip.bytes.begin(), agg_ip.bytes.begin() + 4);
                append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive,
                            kAttrAs4Aggregator, v4);
            }
        }

        // 8. COMMUNITIES
        if (!attrs.communities.empty()) {
            std::vector<uint8_t> v;
            v.reserve(attrs.communities.size() * 4);
            for (uint32_t c : attrs.communities) push_u32(v, c);
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive, kAttrCommunities, v);
        }

        // 9 & 10. ORIGINATOR_ID & CLUSTER_LIST (RFC 4456, iBGP only, Optional Non-transitive)
        if (!params.is_ebgp) {
            if (attrs.originator_id.has_value() && attrs.originator_id->is_v4()) {
                append_attr(attr_bytes, kAttrFlagOptional, kAttrOriginatorId,
                            std::span<const uint8_t>(attrs.originator_id->bytes.data(), 4));
            }
            if (!attrs.cluster_list.empty()) {
                std::vector<uint8_t> v;
                for (const auto& cid : attrs.cluster_list) {
                    if (cid.is_v4()) {
                        v.insert(v.end(), cid.bytes.begin(), cid.bytes.begin() + 4);
                    }
                }
                if (!v.empty()) {
                    append_attr(attr_bytes, kAttrFlagOptional, kAttrClusterList, v);
                }
            }
        }

        // 14. MP_REACH_NLRI (Optional Non-transitive = 0x80)
        if (has_mp_reach && attrs.mp_next_hop.has_value()) {
            std::vector<uint8_t> mp;
            const ip_stack::IpCidr& first_pfx =
                !attrs.mp_reach_paths.empty() ? attrs.mp_reach_paths.front().prefix
                                              : attrs.mp_reach_nlri.front();
            const uint16_t afi =
                (attrs.mp_reach_afi != 0)
                    ? attrs.mp_reach_afi
                    : (first_pfx.network.is_v4() ? kAfiIpv4 : kAfiIpv6);
            const bool use_ap = (afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;
            push_u16(mp, afi);
            mp.push_back(kSafiUnicast);
            if (attrs.mp_next_hop->is_v4()) {
                mp.push_back(4);
                mp.insert(mp.end(), attrs.mp_next_hop->bytes.begin(),
                          attrs.mp_next_hop->bytes.begin() + 4);
            } else {
                const bool include_ll = attrs.mp_link_local_next_hop.has_value() &&
                                        attrs.mp_link_local_next_hop->is_v6();
                mp.push_back(include_ll ? 32 : 16);
                mp.insert(mp.end(), attrs.mp_next_hop->bytes.begin(),
                          attrs.mp_next_hop->bytes.end());
                if (include_ll) {
                    mp.insert(mp.end(), attrs.mp_link_local_next_hop->bytes.begin(),
                              attrs.mp_link_local_next_hop->bytes.end());
                }
            }
            mp.push_back(0);  // Reserved SNPA count = 0
            if (!attrs.mp_reach_paths.empty()) {
                for (const auto& entry : attrs.mp_reach_paths) {
                    encode_nlri_entry(mp, entry.prefix, use_ap, entry.path_id);
                }
            } else {
                for (const auto& p : attrs.mp_reach_nlri) {
                    encode_nlri_entry(mp, p, use_ap, attrs.nlri_path_id);
                }
            }
            append_attr(attr_bytes, kAttrFlagOptional, kAttrMpReachNlri, mp);
        }

        // 17. AS4_PATH (RFC 6793 when 2-byte session carries 4-byte ASNs)
        if (!params.four_byte_asn && needed_as4) {
            const auto as4_bytes = serialize_as_path(attrs.as_path, /*four_byte_asn=*/true);
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive,
                        kAttrAs4Path, as4_bytes);
        }

        // 26. AIGP (RFC 7311: Optional Non-transitive = 0x80, TLV Type=1, Length=11, Value=u64)
        if (attrs.aigp_metric.has_value()) {
            std::vector<uint8_t> tlv;
            tlv.reserve(11);
            tlv.push_back(1);       // AIGP TLV Type 1
            push_u16(tlv, 11);      // TLV Length including 3-byte header
            push_u64(tlv, *attrs.aigp_metric);
            append_attr(attr_bytes, kAttrFlagOptional, kAttrAigp, tlv);
        }

        // 32. LARGE_COMMUNITIES (RFC 8092: Optional Transitive = 0xC0, 12 octets per tuple)
        if (!attrs.large_communities.empty()) {
            std::vector<uint8_t> v;
            v.reserve(attrs.large_communities.size() * 12);
            for (const auto& lc : attrs.large_communities) {
                push_u32(v, lc.global_admin);
                push_u32(v, lc.local_data1);
                push_u32(v, lc.local_data2);
            }
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive,
                        kAttrLargeCommunities, v);
        }

        // 35. OTC — Only to Customer (RFC 9234 §5: Optional Transitive = 0xC0, 4-octet ASN)
        if (attrs.otc.has_value()) {
            std::vector<uint8_t> v;
            v.reserve(4);
            push_u32(v, *attrs.otc);
            append_attr(attr_bytes, kAttrFlagOptional | kAttrFlagTransitive, kAttrOtc, v);
        }
    }

    // 15. MP_UNREACH_NLRI
    if (!mp_unreach.empty()) {
        std::vector<uint8_t> unreach;
        const uint16_t afi =
            (mp_unreach_afi != 0)
                ? mp_unreach_afi
                : (mp_unreach.front().network.is_v4() ? kAfiIpv4 : kAfiIpv6);
        const bool use_ap = (afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;
        push_u16(unreach, afi);
        unreach.push_back(kSafiUnicast);
        for (const auto& p : mp_unreach) {
            encode_nlri_entry(unreach, p, use_ap, attrs.nlri_path_id);
        }
        append_attr(attr_bytes, kAttrFlagOptional, kAttrMpUnreachNlri, unreach);
    }

    std::vector<uint8_t> nlri_bytes;
    for (const auto& p : classic_nlri_v4) {
        if (p.network.is_v4()) {
            encode_nlri_entry(nlri_bytes, p, params.add_path_ipv4, attrs.nlri_path_id);
        }
    }

    const size_t body_len = 2 + withdrawn_bytes.size() + 2 + attr_bytes.size() + nlri_bytes.size();
    if (withdrawn_bytes.size() > 65535u || attr_bytes.size() > 65535u ||
        kBgpHeaderSize + body_len > kBgpExtendedMaxMessage) {
        return {};
    }
    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize + body_len);
    append_bgp_header(out, BgpMessageType::Update, body_len);
    push_u16(out, static_cast<uint16_t>(withdrawn_bytes.size()));
    out.insert(out.end(), withdrawn_bytes.begin(), withdrawn_bytes.end());
    push_u16(out, static_cast<uint16_t>(attr_bytes.size()));
    out.insert(out.end(), attr_bytes.begin(), attr_bytes.end());
    out.insert(out.end(), nlri_bytes.begin(), nlri_bytes.end());
    return out;
}

namespace {

std::vector<uint8_t> build_single_withdraw_update_frame(
    std::span<const uint8_t> withdrawn_bytes,
    std::span<const uint8_t> mp_unreach_nlri_bytes,
    uint16_t mp_unreach_afi) {
    std::vector<uint8_t> attr_bytes;
    if (!mp_unreach_nlri_bytes.empty()) {
        std::vector<uint8_t> unreach;
        unreach.reserve(3 + mp_unreach_nlri_bytes.size());
        push_u16(unreach, mp_unreach_afi);
        unreach.push_back(kSafiUnicast);
        unreach.insert(unreach.end(), mp_unreach_nlri_bytes.begin(), mp_unreach_nlri_bytes.end());
        append_attr(attr_bytes, kAttrFlagOptional, kAttrMpUnreachNlri, unreach);
    }

    const size_t body_len = 2 + withdrawn_bytes.size() + 2 + attr_bytes.size();
    std::vector<uint8_t> out;
    out.reserve(kBgpHeaderSize + body_len);
    append_bgp_header(out, BgpMessageType::Update, body_len);
    push_u16(out, static_cast<uint16_t>(withdrawn_bytes.size()));
    out.insert(out.end(), withdrawn_bytes.begin(), withdrawn_bytes.end());
    push_u16(out, static_cast<uint16_t>(attr_bytes.size()));
    out.insert(out.end(), attr_bytes.begin(), attr_bytes.end());
    return out;
}

/// Splits outbound BGP withdrawals across one or more BGP UPDATE frames strictly `<= 4096 B`
/// so message length never exceeds `kBgpStandardMaxMessage` or wraps `uint16_t`.
std::vector<std::vector<uint8_t>> encode_bgp_withdraw_updates(
    const std::vector<BgpNlriEntry>& classic_withdrawn_v4,
    const std::vector<BgpNlriEntry>& mp_unreach,
    uint16_t mp_unreach_afi,
    const BgpSessionEncodeParams& params) {
    std::vector<std::vector<uint8_t>> v4_items;
    v4_items.reserve(classic_withdrawn_v4.size());
    size_t total_v4_bytes = 0;
    for (const auto& entry : classic_withdrawn_v4) {
        if (entry.prefix.network.is_v4()) {
            std::vector<uint8_t> item;
            encode_nlri_entry(item, entry.prefix, params.add_path_ipv4, entry.path_id);
            total_v4_bytes += item.size();
            v4_items.push_back(std::move(item));
        }
    }

    uint16_t eff_afi = mp_unreach_afi;
    if (eff_afi == 0 && !mp_unreach.empty()) {
        eff_afi = mp_unreach.front().prefix.network.is_v4() ? kAfiIpv4 : kAfiIpv6;
    }
    const bool use_mp_ap = (eff_afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;

    std::vector<std::vector<uint8_t>> mp_items;
    mp_items.reserve(mp_unreach.size());
    size_t total_mp_bytes = 0;
    for (const auto& entry : mp_unreach) {
        std::vector<uint8_t> item;
        encode_nlri_entry(item, entry.prefix, use_mp_ap, entry.path_id);
        total_mp_bytes += item.size();
        mp_items.push_back(std::move(item));
    }

    if (v4_items.empty() && mp_items.empty()) {
        return {build_single_withdraw_update_frame({}, {}, eff_afi)};
    }

    // Fast path: if both classic IPv4 withdrawn routes and MP_UNREACH_NLRI fit together inside
    // a single `<= 4096 B` UPDATE message, emit them in one frame.
    const size_t combined_mp_attr_len =
        mp_items.empty() ? 0 : (((3 + total_mp_bytes) > 255 ? 4 : 3) + 3 + total_mp_bytes);
    if (23 + total_v4_bytes + combined_mp_attr_len <= kBgpStandardMaxMessage) {
        std::vector<uint8_t> w_all;
        w_all.reserve(total_v4_bytes);
        for (const auto& it : v4_items) w_all.insert(w_all.end(), it.begin(), it.end());

        std::vector<uint8_t> mp_all;
        mp_all.reserve(total_mp_bytes);
        for (const auto& it : mp_items) mp_all.insert(mp_all.end(), it.begin(), it.end());

        return {build_single_withdraw_update_frame(w_all, mp_all, eff_afi)};
    }

    std::vector<std::vector<uint8_t>> frames;

    // 1. Chunk classic IPv4 Withdrawn Routes (`23 + chunk.size() <= 4096`).
    if (!v4_items.empty()) {
        std::vector<uint8_t> chunk;
        chunk.reserve(kBgpStandardMaxMessage);
        for (const auto& item : v4_items) {
            if (!chunk.empty() && 23 + chunk.size() + item.size() > kBgpStandardMaxMessage) {
                frames.push_back(build_single_withdraw_update_frame(chunk, {}, 0));
                chunk.clear();
            }
            chunk.insert(chunk.end(), item.begin(), item.end());
        }
        if (!chunk.empty()) {
            frames.push_back(build_single_withdraw_update_frame(chunk, {}, 0));
        }
    }

    // 2. Chunk MP_UNREACH_NLRI (`23 + attr_hdr + 3 + chunk.size() <= 4096`).
    if (!mp_items.empty()) {
        std::vector<uint8_t> chunk;
        chunk.reserve(kBgpStandardMaxMessage);
        for (const auto& item : mp_items) {
            const size_t next_unreach_len = 3 + chunk.size() + item.size();
            const size_t next_attr_hdr = (next_unreach_len > 255) ? 4 : 3;
            if (!chunk.empty() &&
                23 + next_attr_hdr + next_unreach_len > kBgpStandardMaxMessage) {
                frames.push_back(build_single_withdraw_update_frame({}, chunk, eff_afi));
                chunk.clear();
            }
            chunk.insert(chunk.end(), item.begin(), item.end());
        }
        if (!chunk.empty()) {
            frames.push_back(build_single_withdraw_update_frame({}, chunk, eff_afi));
        }
    }

    return frames;
}

}  // namespace

std::vector<uint8_t> encode_bgp_withdraw_paths(
    const std::vector<BgpNlriEntry>& classic_withdrawn_v4,
    const std::vector<BgpNlriEntry>& mp_unreach,
    uint16_t mp_unreach_afi,
    const BgpSessionEncodeParams& params) {
    const auto frames =
        encode_bgp_withdraw_updates(classic_withdrawn_v4, mp_unreach, mp_unreach_afi, params);
    if (frames.size() == 1) {
        return frames.front();
    }
    size_t total = 0;
    for (const auto& f : frames) total += f.size();
    std::vector<uint8_t> out;
    out.reserve(total);
    for (const auto& f : frames) {
        out.insert(out.end(), f.begin(), f.end());
    }
    return out;
}

DecodedBgpUpdate decode_bgp_update(std::span<const uint8_t> frame,
                                   const BgpSessionEncodeParams& params) {
    DecodedBgpUpdate res;
    auto fail_reset = [&](BgpErrorCode code, uint8_t subcode, const char* msg) {
        res.action = UpdateErrorAction::SessionReset;
        res.notify_code = code;
        res.notify_subcode = subcode;
        res.diagnostic = msg;
        return res;
    };

    auto hdr = peek_bgp_frame_header(frame, params.extended_message,
                                     res.notify_code, res.notify_subcode, res.notify_data);
    if (!hdr.has_value()) {
        res.action = UpdateErrorAction::SessionReset;
        res.diagnostic = "invalid BGP header on UPDATE";
        return res;
    }
    if (hdr->type != BgpMessageType::Update || frame.size() != hdr->length) {
        return fail_reset(BgpErrorCode::MessageHeaderError, 2, "truncated UPDATE frame");
    }

    const uint8_t* body = frame.data() + kBgpHeaderSize;
    const size_t body_len = frame.size() - kBgpHeaderSize;
    if (body_len < 4) {
        return fail_reset(BgpErrorCode::MessageHeaderError, 2, "UPDATE shorter than 23 bytes");
    }

    const uint16_t withdrawn_len = read_u16(body);
    if (2 + static_cast<size_t>(withdrawn_len) + 2 > body_len) {
        return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                          "Withdrawn Routes Length overflows UPDATE");
    }
    if (!decode_nlri_entries(body + 2, withdrawn_len, 4, params.add_path_ipv4,
                             res.withdrawn, res.withdrawn_paths)) {
        return fail_reset(BgpErrorCode::UpdateMessageError, 10,
                          "malformed IPv4 prefix in Withdrawn Routes");
    }

    const uint16_t attr_len = read_u16(body + 2 + withdrawn_len);
    const size_t attr_offset = 4 + static_cast<size_t>(withdrawn_len);
    if (attr_offset + static_cast<size_t>(attr_len) > body_len) {
        return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                          "Total Path Attribute Length overflows UPDATE");
    }

    const size_t nlri_offset = attr_offset + static_cast<size_t>(attr_len);
    if (!decode_nlri_entries(body + nlri_offset, body_len - nlri_offset, 4, params.add_path_ipv4,
                             res.classic_nlri_v4, res.classic_nlri_v4_paths)) {
        return fail_reset(BgpErrorCode::UpdateMessageError, 10,
                          "malformed IPv4 prefix in classic NLRI");
    }
    if (!res.classic_nlri_v4_paths.empty()) {
        res.attrs.nlri_path_id = res.classic_nlri_v4_paths.front().path_id;
    }

    // Parse Path Attributes applying RFC 7606 error classification.
    bool treat_as_withdraw = false;
    std::string taw_reason;
    auto mark_taw = [&](const char* reason) {
        if (!treat_as_withdraw) {
            treat_as_withdraw = true;
            taw_reason = reason;
        }
    };

    std::set<uint8_t> seen_attrs;
    bool has_origin = false;
    bool has_as_path = false;
    bool has_next_hop_v4 = false;
    std::optional<std::vector<BgpAsPathSegment>> parsed_as4_path;
    std::optional<std::pair<uint32_t, ip_stack::IpAddr>> parsed_as4_agg;

    const uint8_t* abuf = body + attr_offset;
    size_t apos = 0;
    while (apos < attr_len) {
        if (apos + 2 > attr_len) {
            return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                              "truncated Path Attribute header");
        }
        const uint8_t flags = abuf[apos];
        const uint8_t code = abuf[apos + 1];
        apos += 2;

        size_t alen = 0;
        if ((flags & kAttrFlagExtendedLen) != 0) {
            if (apos + 2 > attr_len) {
                return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                                  "truncated extended Path Attribute length");
            }
            alen = read_u16(abuf + apos);
            apos += 2;
        } else {
            if (apos + 1 > attr_len) {
                return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                                  "truncated Path Attribute length");
            }
            alen = abuf[apos];
            apos += 1;
        }

        if (apos + alen > attr_len) {
            // RFC 7606 §4: attribute length overruns Total Path Attribute Length.
            return fail_reset(BgpErrorCode::UpdateMessageError, 5,
                              "Path Attribute length exceeds Total Path Attribute Length");
        }

        const uint8_t* aval = abuf + apos;
        apos += alen;

        // RFC 7606 §3(e): duplicate attributes -> discard duplicates except MP_REACH/MP_UNREACH.
        if (!seen_attrs.insert(code).second) {
            if (code == kAttrMpReachNlri || code == kAttrMpUnreachNlri) {
                return fail_reset(BgpErrorCode::UpdateMessageError, 1,
                                  "duplicate MP_REACH_NLRI or MP_UNREACH_NLRI attribute");
            }
            ++res.discarded_attributes;
            continue;
        }

        switch (code) {
            case kAttrOrigin: {
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 1 || aval[0] > 2) {
                    mark_taw("RFC 7606 §7.1: malformed ORIGIN attribute");
                    break;
                }
                res.attrs.origin = aval[0];
                has_origin = true;
                break;
            }
            case kAttrAsPath: {
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    !parse_as_path_bytes(aval, alen, params.four_byte_asn, res.attrs.as_path)) {
                    mark_taw("RFC 7606 §7.2: malformed AS_PATH attribute");
                    break;
                }
                has_as_path = true;
                break;
            }
            case kAttrNextHop: {
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 4) {
                    mark_taw("RFC 7606 §7.3: malformed NEXT_HOP attribute length/flags");
                    break;
                }
                ip_stack::IpAddr nh;
                nh.family = 4;
                nh.bytes.fill(0);
                std::memcpy(nh.bytes.data(), aval, 4);
                if (is_invalid_bgp_next_hop_addr(nh)) {
                    mark_taw("RFC 7606 §7.3: syntactically invalid IPv4 NEXT_HOP");
                    break;
                }
                res.attrs.next_hop_v4 = nh;
                has_next_hop_v4 = true;
                break;
            }
            case kAttrMed: {
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) != 0 ||
                    alen != 4) {
                    mark_taw("RFC 7606 §7.4: malformed MULTI_EXIT_DISC attribute");
                    break;
                }
                res.attrs.med = read_u32(aval);
                break;
            }
            case kAttrLocalPref: {
                if (params.is_ebgp) {
                    // RFC 7606 §7.5: LOCAL_PREF on eBGP -> attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                if ((flags & kAttrFlagOptional) != 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 4) {
                    mark_taw("RFC 7606 §7.5: malformed LOCAL_PREF attribute on iBGP");
                    break;
                }
                res.attrs.local_pref = read_u32(aval);
                break;
            }
            case kAttrAtomicAggregate: {
                if (alen != 0) {
                    // RFC 7606 §7.6: attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                res.attrs.atomic_aggregate = true;
                break;
            }
            case kAttrAggregator: {
                const size_t expected = params.four_byte_asn ? 8 : 6;
                if (alen != expected) {
                    // RFC 7606 §7.7: attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                const uint32_t agg_as =
                    params.four_byte_asn ? read_u32(aval) : static_cast<uint32_t>(read_u16(aval));
                ip_stack::IpAddr agg_ip;
                agg_ip.family = 4;
                std::memcpy(agg_ip.bytes.data(), aval + (params.four_byte_asn ? 4 : 2), 4);
                res.attrs.aggregator = std::make_pair(agg_as, agg_ip);
                break;
            }
            case kAttrCommunities: {
                if (alen == 0 || (alen % 4) != 0) {
                    // RFC 7606 §7.8: attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                res.attrs.communities.reserve(alen / 4);
                for (size_t off = 0; off < alen; off += 4) {
                    res.attrs.communities.push_back(read_u32(aval + off));
                }
                break;
            }
            case kAttrOriginatorId: {
                if (params.is_ebgp) {
                    ++res.discarded_attributes;
                    break;
                }
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) != 0 ||
                    alen != 4) {
                    mark_taw("RFC 7606 §7.9: malformed ORIGINATOR_ID attribute");
                    break;
                }
                ip_stack::IpAddr oid;
                oid.family = 4;
                std::memcpy(oid.bytes.data(), aval, 4);
                res.attrs.originator_id = oid;
                break;
            }
            case kAttrClusterList: {
                if (params.is_ebgp) {
                    ++res.discarded_attributes;
                    break;
                }
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) != 0 ||
                    alen == 0 || (alen % 4) != 0) {
                    mark_taw("RFC 7606 §7.10: malformed CLUSTER_LIST attribute");
                    break;
                }
                for (size_t off = 0; off < alen; off += 4) {
                    ip_stack::IpAddr cid;
                    cid.family = 4;
                    std::memcpy(cid.bytes.data(), aval + off, 4);
                    res.attrs.cluster_list.push_back(cid);
                }
                break;
            }
            case kAttrMpReachNlri: {
                // RFC 7606 §7.11: malformed MP_REACH_NLRI requires session reset.
                if (alen < 5) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "MP_REACH_NLRI shorter than 5 bytes");
                }
                const uint16_t afi = read_u16(aval);
                const uint8_t safi = aval[2];
                const uint8_t nh_len = aval[3];
                if ((afi != kAfiIpv4 && afi != kAfiIpv6) || safi != kSafiUnicast) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "unsupported AFI/SAFI in MP_REACH_NLRI");
                }
                if (4 + static_cast<size_t>(nh_len) + 1 > alen) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "MP_REACH_NLRI next-hop length overflows attribute");
                }
                bool mp_nh_invalid = false;
                const uint8_t* nh_ptr = aval + 4;
                if (nh_len == 4 && afi == kAfiIpv4) {
                    ip_stack::IpAddr nh;
                    nh.family = 4;
                    std::memcpy(nh.bytes.data(), nh_ptr, 4);
                    res.attrs.mp_next_hop = nh;
                    mp_nh_invalid = is_invalid_bgp_next_hop_addr(nh);
                } else if (nh_len == 16) {
                    ip_stack::IpAddr nh;
                    nh.family = 6;
                    std::memcpy(nh.bytes.data(), nh_ptr, 16);
                    res.attrs.mp_next_hop = nh;
                    mp_nh_invalid = is_invalid_bgp_next_hop_addr(nh);
                } else if (nh_len == 32) {
                    ip_stack::IpAddr nh_g;
                    nh_g.family = 6;
                    std::memcpy(nh_g.bytes.data(), nh_ptr, 16);
                    ip_stack::IpAddr nh_ll;
                    nh_ll.family = 6;
                    std::memcpy(nh_ll.bytes.data(), nh_ptr + 16, 16);
                    if (!is_unspecified_addr(nh_g) && is_invalid_bgp_next_hop_addr(nh_g)) {
                        mp_nh_invalid = true;
                    }
                    if (is_invalid_bgp_next_hop_addr(nh_ll)) {
                        mp_nh_invalid = true;
                    }
                    res.attrs.mp_next_hop = is_unspecified_addr(nh_g) ? nh_ll : nh_g;
                    res.attrs.mp_link_local_next_hop = nh_ll;
                    if (is_invalid_bgp_next_hop_addr(*res.attrs.mp_next_hop)) {
                        mp_nh_invalid = true;
                    }
                } else {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "invalid next-hop length in MP_REACH_NLRI");
                }

                const size_t nlri_pos = 4 + static_cast<size_t>(nh_len) + 1;
                const uint8_t fam = (afi == kAfiIpv4) ? 4 : 6;
                const bool use_ap = (afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;
                res.attrs.mp_reach_afi = afi;
                if (!decode_nlri_entries(aval + nlri_pos, alen - nlri_pos, fam, use_ap,
                                         res.attrs.mp_reach_nlri, res.attrs.mp_reach_paths)) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "malformed NLRI inside MP_REACH_NLRI");
                }
                if (!res.attrs.mp_reach_paths.empty() && res.classic_nlri_v4_paths.empty()) {
                    res.attrs.nlri_path_id = res.attrs.mp_reach_paths.front().path_id;
                }
                if (mp_nh_invalid) {
                    mark_taw("syntactically invalid next hop in MP_REACH_NLRI");
                }
                break;
            }
            case kAttrMpUnreachNlri: {
                if (alen < 3) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "MP_UNREACH_NLRI shorter than 3 bytes");
                }
                const uint16_t afi = read_u16(aval);
                const uint8_t safi = aval[2];
                if ((afi != kAfiIpv4 && afi != kAfiIpv6) || safi != kSafiUnicast) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "unsupported AFI/SAFI in MP_UNREACH_NLRI");
                }
                const uint8_t fam = (afi == kAfiIpv4) ? 4 : 6;
                const bool use_ap = (afi == kAfiIpv4) ? params.add_path_ipv4 : params.add_path_ipv6;
                if (!decode_nlri_entries(aval + 3, alen - 3, fam, use_ap,
                                         res.withdrawn, res.withdrawn_paths)) {
                    return fail_reset(BgpErrorCode::UpdateMessageError, 9,
                                      "malformed NLRI inside MP_UNREACH_NLRI");
                }
                break;
            }
            case kAttrAs4Path: {
                if (params.four_byte_asn) {
                    // RFC 6793 §4.1: discard AS4_PATH on native 4-octet BGP sessions.
                    ++res.discarded_attributes;
                    break;
                }
                std::vector<BgpAsPathSegment> segs4;
                if (!parse_as_path_bytes(aval, alen, /*four_byte_asn=*/true, segs4)) {
                    ++res.discarded_attributes;
                    break;
                }
                parsed_as4_path = std::move(segs4);
                break;
            }
            case kAttrAs4Aggregator: {
                if (params.four_byte_asn || alen != 8) {
                    ++res.discarded_attributes;
                    break;
                }
                const uint32_t agg_as4 = read_u32(aval);
                ip_stack::IpAddr agg_ip;
                agg_ip.family = 4;
                std::memcpy(agg_ip.bytes.data(), aval + 4, 4);
                parsed_as4_agg = std::make_pair(agg_as4, agg_ip);
                break;
            }
            case kAttrAigp: {
                // RFC 7311 §3.2 / RFC 7606 §7.13: malformed AIGP -> attribute discard.
                size_t tpos = 0;
                bool aigp_bad = (alen < 11);
                std::optional<uint64_t> first_aigp;
                while (!aigp_bad && tpos < alen) {
                    if (tpos + 3 > alen) {
                        aigp_bad = true;
                        break;
                    }
                    const uint8_t tlv_type = aval[tpos];
                    const uint16_t tlv_len = read_u16(aval + tpos + 1);
                    if (tlv_len < 3 || tpos + tlv_len > alen) {
                        aigp_bad = true;
                        break;
                    }
                    if (tlv_type == 1) {
                        if (tlv_len != 11) {
                            aigp_bad = true;
                            break;
                        }
                        if (!first_aigp.has_value()) {
                            first_aigp = read_u64(aval + tpos + 3);
                        }
                    }
                    tpos += tlv_len;
                }
                if (aigp_bad || !first_aigp.has_value()) {
                    ++res.discarded_attributes;
                } else {
                    res.attrs.aigp_metric = *first_aigp;
                }
                break;
            }
            case kAttrLargeCommunities: {
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen == 0 || (alen % 12) != 0) {
                    // RFC 8092 §4 / RFC 7606: malformed LARGE_COMMUNITIES -> attribute discard.
                    ++res.discarded_attributes;
                    break;
                }
                res.attrs.large_communities.reserve(alen / 12);
                for (size_t off = 0; off < alen; off += 12) {
                    BgpLargeCommunity lc;
                    lc.global_admin = read_u32(aval + off);
                    lc.local_data1 = read_u32(aval + off + 4);
                    lc.local_data2 = read_u32(aval + off + 8);
                    res.attrs.large_communities.push_back(lc);
                }
                break;
            }
            case kAttrOtc: {
                // RFC 9234 §5: OTC is Optional Transitive (Type 35) with length == 4 octets;
                // a malformed OTC attribute SHALL be handled using RFC 7606 "treat-as-withdraw".
                if ((flags & kAttrFlagOptional) == 0 ||
                    (flags & kAttrFlagTransitive) == 0 ||
                    alen != 4) {
                    mark_taw("RFC 9234 §5: malformed OTC attribute");
                    break;
                }
                res.attrs.otc = read_u32(aval);
                break;
            }
            default: {
                // Unrecognized attribute: if Well-known (Optional bit clear) -> treat-as-withdraw
                // when NLRIs present, else ignore optional transitive/non-transitive safely.
                if ((flags & kAttrFlagOptional) == 0) {
                    mark_taw("unrecognized well-known attribute");
                }
                break;
            }
        }
    }

    // Reconstruct 4-octet AS_PATH on legacy 2-octet speaker sessions per RFC 6793 §4.2.3.
    if (!params.four_byte_asn && has_as_path && parsed_as4_path.has_value()) {
        const size_t n2 = total_as_count(res.attrs.as_path);
        const size_t n4 = total_as_count(*parsed_as4_path);
        if (n2 >= n4) {
            const size_t keep_leading = n2 - n4;
            std::vector<BgpAsPathSegment> merged;
            size_t kept = 0;
            for (const auto& s : res.attrs.as_path) {
                if (kept >= keep_leading) break;
                BgpAsPathSegment part;
                part.segment_type = s.segment_type;
                for (uint32_t a : s.asns) {
                    if (kept >= keep_leading) break;
                    part.asns.push_back(a);
                    ++kept;
                }
                if (!part.asns.empty()) merged.push_back(std::move(part));
            }
            for (const auto& s4 : *parsed_as4_path) {
                merged.push_back(s4);
            }
            res.attrs.as_path = std::move(merged);
        }
    }
    if (!params.four_byte_asn && parsed_as4_agg.has_value() &&
        res.attrs.aggregator.has_value() &&
        res.attrs.aggregator->first == kBgpAsTrans) {
        res.attrs.aggregator = *parsed_as4_agg;
    }

    // Check mandatory attributes whenever reachable NLRIs are present (RFC 7606 §3(c)).
    const bool has_any_reachable =
        !res.classic_nlri_v4.empty() || !res.attrs.mp_reach_nlri.empty();
    if (has_any_reachable) {
        if (!has_origin) mark_taw("missing mandatory ORIGIN attribute");
        if (!has_as_path) mark_taw("missing mandatory AS_PATH attribute");
        if (!res.classic_nlri_v4.empty() && !has_next_hop_v4) {
            mark_taw("missing mandatory NEXT_HOP attribute for classic IPv4 NLRI");
        }
    }

    if (treat_as_withdraw) {
        if (has_any_reachable) {
            res.action = UpdateErrorAction::TreatAsWithdraw;
            res.diagnostic = taw_reason;
            for (const auto& p : res.classic_nlri_v4) res.withdrawn.push_back(p);
            for (const auto& p : res.attrs.mp_reach_nlri) res.withdrawn.push_back(p);
            for (const auto& ep : res.classic_nlri_v4_paths) res.withdrawn_paths.push_back(ep);
            for (const auto& ep : res.attrs.mp_reach_paths) res.withdrawn_paths.push_back(ep);
            res.classic_nlri_v4.clear();
            res.classic_nlri_v4_paths.clear();
            res.attrs.mp_reach_nlri.clear();
            res.attrs.mp_reach_paths.clear();
        } else {
            // Pure withdrawal UPDATE with stray malformed attribute: apply withdrawals cleanly.
            ++res.discarded_attributes;
        }
    }
    return res;
}

// --------------------------------------------------------- Route-Map Eval ---

bool apply_route_map(const std::vector<RouteMapRule>& rules,
                     RouteMapDirection direction,
                     uint32_t local_asn,
                     uint32_t remote_asn,
                     const ip_stack::IpCidr& raw_prefix,
                     RouteMapMutableRoute& route) {
    const ip_stack::IpCidr prefix = canonicalize_cidr(raw_prefix);

    auto has_comm = [&](uint32_t c) noexcept {
        return std::find(route.communities.begin(), route.communities.end(), c) !=
               route.communities.end();
    };
    auto has_lcomm = [&](const BgpLargeCommunity& lc) noexcept {
        return std::find(route.large_communities.begin(), route.large_communities.end(), lc) !=
               route.large_communities.end();
    };

    for (const auto& rule : rules) {
        if (!rule.match_prefixes.empty() && !prefix_list_allows(rule.match_prefixes, prefix)) {
            continue;
        }
        bool all_comm_ok = true;
        for (uint32_t c : rule.match_communities_all) {
            if (!has_comm(c)) {
                all_comm_ok = false;
                break;
            }
        }
        if (!all_comm_ok) continue;

        if (!rule.match_communities_any.empty()) {
            bool any_comm_ok = false;
            for (uint32_t c : rule.match_communities_any) {
                if (has_comm(c)) {
                    any_comm_ok = true;
                    break;
                }
            }
            if (!any_comm_ok) continue;
        }

        bool all_lcomm_ok = true;
        for (const auto& lc : rule.match_large_communities_all) {
            if (!has_lcomm(lc)) {
                all_lcomm_ok = false;
                break;
            }
        }
        if (!all_lcomm_ok) continue;

        if (!rule.match_large_communities_any.empty()) {
            bool any_lcomm_ok = false;
            for (const auto& lc : rule.match_large_communities_any) {
                if (has_lcomm(lc)) {
                    any_lcomm_ok = true;
                    break;
                }
            }
            if (!any_lcomm_ok) continue;
        }

        bool as_contains_ok = true;
        for (uint32_t asn : rule.match_as_path_contains) {
            if (!as_path_contains(route.as_path, asn)) {
                as_contains_ok = false;
                break;
            }
        }
        if (!as_contains_ok) continue;

        if (rule.match_first_as.has_value() &&
            first_neighbor_as(route.as_path) != rule.match_first_as) {
            continue;
        }

        if (rule.match_min_as_path_len.has_value() || rule.match_max_as_path_len.has_value()) {
            const uint32_t plen = compute_as_path_length(route.as_path);
            if (rule.match_min_as_path_len.has_value() && plen < *rule.match_min_as_path_len) {
                continue;
            }
            if (rule.match_max_as_path_len.has_value() && plen > *rule.match_max_as_path_len) {
                continue;
            }
        }

        if (rule.match_origin.has_value() && route.origin != *rule.match_origin) {
            continue;
        }
        if (rule.match_has_otc.has_value() && route.otc.has_value() != *rule.match_has_otc) {
            continue;
        }

        if (rule.action == RouteMapAction::Deny) {
            return false;
        }

        // Apply Permit mutations in deterministic order.
        if (rule.set_local_pref.has_value()) {
            route.local_pref = *rule.set_local_pref;
        }
        if (rule.clear_med) {
            route.med.reset();
            route.med_explicitly_set = false;
        }
        if (rule.set_med.has_value()) {
            route.med = *rule.set_med;
            route.med_explicitly_set = true;
        }
        if (rule.set_origin.has_value()) {
            route.origin = *rule.set_origin;
        }

        if (!rule.prepend_asns.empty() || rule.prepend_count > 0) {
            std::vector<uint32_t> to_prepend;
            to_prepend.reserve(rule.prepend_asns.size() + rule.prepend_count);
            for (uint32_t asn : rule.prepend_asns) {
                to_prepend.push_back(asn);
            }
            const uint32_t auto_asn =
                (direction == RouteMapDirection::Import) ? remote_asn : local_asn;
            if (auto_asn != 0) {
                for (uint8_t i = 0; i < rule.prepend_count; ++i) {
                    to_prepend.push_back(auto_asn);
                }
            }
            if (!to_prepend.empty()) {
                if (!route.as_path.empty() && route.as_path.front().segment_type == 2 &&
                    route.as_path.front().asns.size() + to_prepend.size() <= 255) {
                    route.as_path.front().asns.insert(route.as_path.front().asns.begin(),
                                                      to_prepend.begin(), to_prepend.end());
                } else {
                    BgpAsPathSegment seg;
                    seg.segment_type = 2;
                    seg.asns = std::move(to_prepend);
                    route.as_path.insert(route.as_path.begin(), std::move(seg));
                }
            }
        }

        if (rule.clear_communities) {
            route.communities.clear();
        }
        if (rule.set_communities.has_value()) {
            route.communities.clear();
            for (uint32_t c : *rule.set_communities) {
                if (!has_comm(c)) route.communities.push_back(c);
            }
        }
        if (!rule.remove_communities.empty()) {
            route.communities.erase(
                std::remove_if(route.communities.begin(), route.communities.end(),
                               [&](uint32_t c) {
                                   return std::find(rule.remove_communities.begin(),
                                                    rule.remove_communities.end(),
                                                    c) != rule.remove_communities.end();
                               }),
                route.communities.end());
        }
        for (uint32_t c : rule.add_communities) {
            if (!has_comm(c)) route.communities.push_back(c);
        }

        if (rule.clear_large_communities) {
            route.large_communities.clear();
        }
        if (rule.set_large_communities.has_value()) {
            route.large_communities.clear();
            for (const auto& lc : *rule.set_large_communities) {
                if (!has_lcomm(lc)) route.large_communities.push_back(lc);
            }
        }
        if (!rule.remove_large_communities.empty()) {
            route.large_communities.erase(
                std::remove_if(route.large_communities.begin(), route.large_communities.end(),
                               [&](const BgpLargeCommunity& lc) {
                                   return std::find(rule.remove_large_communities.begin(),
                                                    rule.remove_large_communities.end(),
                                                    lc) != rule.remove_large_communities.end();
                               }),
                route.large_communities.end());
        }
        for (const auto& lc : rule.add_large_communities) {
            if (!has_lcomm(lc)) route.large_communities.push_back(lc);
        }

        if (rule.add_aigp_us.has_value()) {
            route.aigp_metric = sat_add_u64(route.aigp_metric.value_or(0), *rule.add_aigp_us);
        }

        if (!rule.continue_next) {
            return true;
        }
    }
    return false;  // Implicit end-of-map deny
}

// ------------------------------------------------------------- BgpEngine ---

struct AdjRibKey {
    ip_stack::IpCidr prefix{};
    uint32_t path_id{0};

    bool operator==(const AdjRibKey& o) const noexcept {
        return prefix == o.prefix && path_id == o.path_id;
    }
};

struct AdjRibKeyLess {
    bool operator()(const AdjRibKey& a, const AdjRibKey& b) const noexcept {
        IpCidrLess cl;
        if (cl(a.prefix, b.prefix)) return true;
        if (cl(b.prefix, a.prefix)) return false;
        return a.path_id < b.path_id;
    }
};

struct BgpEngine::LearnedRoute {
    ip_stack::IpCidr prefix{};
    uint32_t remote_path_id{0};
    ip_stack::IpAddr next_hop{};
    std::string next_hop_link_scope;  // non-empty when `next_hop` is link-local on a PeerLink
    uint32_t local_pref{100};
    uint8_t origin{0};
    std::vector<BgpAsPathSegment> as_path;
    std::optional<uint32_t> med;
    std::optional<uint64_t> received_aigp;
    std::vector<uint32_t> communities;
    std::vector<BgpLargeCommunity> large_communities;
    std::optional<uint32_t> otc;
    std::optional<ip_stack::IpAddr> originator_id;
    std::vector<ip_stack::IpAddr> cluster_list;
    ip_stack::IpAddr sender_router_id{};
    bool from_ebgp{true};
    bool from_rr_client{false};
};

struct BgpEngine::ResolvedCandidate {
    bool is_local_origin{false};
    ip_stack::IpCidr prefix{};
    uint32_t remote_path_id{0};
    uint32_t local_path_id{0};
    FibDisposition disposition{FibDisposition::Drop};
    std::string source_neighbor_id;
    std::string egress_link_name;
    std::shared_ptr<PeerLink> egress_peer_link;
    std::shared_ptr<std::atomic<bool>> egress_link_retired;
    std::optional<ip_stack::IpAddr> gateway;

    // Ranking attributes
    uint32_t local_pref{100};
    std::optional<uint64_t> received_aigp;
    std::optional<uint64_t> total_aigp;
    uint32_t as_path_len{0};
    std::vector<BgpAsPathSegment> as_path;
    uint8_t origin{0};
    std::optional<uint32_t> med;
    std::optional<uint32_t> first_as;
    bool from_ebgp{false};
    bool from_rr_client{false};
    uint64_t next_hop_cost_us{0};
    uint32_t tie_router_id{0};
    size_t cluster_list_len{0};
    std::string tie_neighbor_key;

    // Attributes preserved for export
    ip_stack::IpAddr original_next_hop{};
    std::string original_next_hop_scope;
    std::vector<uint32_t> communities;
    std::vector<BgpLargeCommunity> large_communities;
    std::optional<uint32_t> otc;
    std::optional<ip_stack::IpAddr> originator_id;
    std::vector<ip_stack::IpAddr> cluster_list;
    ip_stack::IpAddr sender_router_id{};
};

struct ExportedRouteSignature {
    ip_stack::IpAddr next_hop{};
    uint8_t origin{0};
    std::vector<BgpAsPathSegment> as_path;
    std::optional<uint32_t> med;
    std::optional<uint32_t> local_pref;
    std::optional<uint64_t> aigp_metric;
    std::optional<ip_stack::IpAddr> originator_id;
    std::vector<ip_stack::IpAddr> cluster_list;
    std::vector<uint32_t> communities;
    std::vector<BgpLargeCommunity> large_communities;
    std::optional<uint32_t> otc;
    bool via_mp_reach{false};

    bool operator==(const ExportedRouteSignature& o) const {
        if (next_hop != o.next_hop || origin != o.origin ||
            med != o.med || local_pref != o.local_pref ||
            aigp_metric != o.aigp_metric || originator_id != o.originator_id ||
            cluster_list != o.cluster_list || communities != o.communities ||
            large_communities != o.large_communities || otc != o.otc ||
            via_mp_reach != o.via_mp_reach || as_path.size() != o.as_path.size()) {
            return false;
        }
        for (size_t i = 0; i < as_path.size(); ++i) {
            if (as_path[i].segment_type != o.as_path[i].segment_type ||
                as_path[i].asns != o.as_path[i].asns) {
                return false;
            }
        }
        return true;
    }
};

struct BgpEngine::PendingChannelReset {
    std::shared_ptr<PeerLink> link;
    uint64_t expected_epoch{0};
};

struct BgpEngine::NeighborSession {
    struct CollidingTcpConn {
        int fd{-1};
        BgpFsmState state{BgpFsmState::Idle};
        std::optional<ip_stack::IpAddr> local_sock_ip;
        std::vector<uint8_t> rx_buf;
        std::vector<uint8_t> tx_buf;
        size_t tx_off{0};
        std::chrono::steady_clock::time_point opened_at{};
    };

    std::string id;
    std::string sort_key;
    bool is_link{true};
    bool multihop{false};

    // Link neighbor fields
    std::string link_name;
    std::shared_ptr<PeerLink> link;
    std::shared_ptr<std::atomic<bool>> link_retired{std::make_shared<std::atomic<bool>>(false)};
    LinkMetrics latest_metrics{};
    bool channel_bound{false};
    uint64_t bound_epoch{0};

    // External TCP neighbor fields
    ip_stack::IpAddr ext_peer_ip{};
    uint16_t ext_port{179};
    bool ext_passive{false};
    int tcp_fd{-1};
    bool tcp_connecting{false};
    bool tcp_is_outbound{false};
    std::optional<ip_stack::IpAddr> local_sock_ip;
    std::chrono::steady_clock::time_point connect_deadline{};
    std::chrono::steady_clock::time_point next_dial_at{};
    uint32_t dial_failures{0};
    CollidingTcpConn collision_conn{};

    // Common policy fields
    uint32_t remote_asn{0};
    uint16_t cfg_keepalive_sec{60};
    uint16_t cfg_hold_time_sec{180};
    std::vector<PrefixRule> allow_in_prefixes;
    std::vector<PrefixRule> allow_out_prefixes;
    uint32_t max_prefixes{2000};
    uint32_t local_pref{100};
    bool local_pref_explicit{false};
    std::optional<BgpRole> local_role;
    bool strict_role{false};
    bool route_reflector_client{false};
    BgpAddPathMode cfg_add_path{BgpAddPathMode::None};
    uint32_t add_path_max{4};
    std::optional<std::vector<RouteMapRule>> import_policy;
    std::optional<std::vector<RouteMapRule>> export_policy;
    bool aigp{false};
    bool telemetry_routing{false};
    bool strict_rpf{false};
    uint64_t link_cost_us{1000};
    std::optional<ip_stack::IpAddr> next_hop_v4;
    std::optional<ip_stack::IpAddr> next_hop_v6;

    // Smoothed data-plane RTT telemetry with hysteresis (never control_rtt_us)
    uint64_t ewma_data_rtt_us{0};
    uint64_t committed_data_rtt_us{0};
    std::optional<std::chrono::steady_clock::time_point> candidate_rtt_since;

    // Negotiated BGP FSM state
    BgpFsmState state{BgpFsmState::Idle};
    ip_stack::IpAddr peer_router_id{};
    uint16_t negotiated_hold_sec{180};
    uint16_t negotiated_keepalive_sec{60};
    bool neg_four_byte_asn{true};
    bool neg_extended_msg{false};
    bool neg_mp_ipv4{false};
    bool neg_mp_ipv6{false};
    bool neg_rfc8950{false};
    bool neg_link_local_nh{false};
    bool neg_add_path_rx_v4{false};
    bool neg_add_path_tx_v4{false};
    bool neg_add_path_rx_v6{false};
    bool neg_add_path_tx_v6{false};
    std::optional<BgpRole> neg_remote_role;

    std::chrono::steady_clock::time_point last_valid_bgp_rx{};
    std::chrono::steady_clock::time_point last_bgp_tx{};
    std::chrono::milliseconds keepalive_wait_dur{0};
    std::chrono::steady_clock::time_point idle_hold_until{};

    std::vector<uint8_t> rx_buf;
    std::vector<uint8_t> tx_buf;
    size_t tx_off{0};

    std::map<AdjRibKey, LearnedRoute, AdjRibKeyLess> adj_rib_in;
    size_t adj_in_v4_count{0};
    size_t adj_in_v6_count{0};
    std::map<AdjRibKey, ExportedRouteSignature, AdjRibKeyLess> adj_rib_out;

    uint64_t updates_received{0};
    uint64_t updates_sent{0};
    uint64_t notifications_sent{0};
    uint64_t notifications_received{0};
    uint64_t treat_as_withdraw_count{0};
    uint64_t attribute_discard_count{0};
    uint64_t route_leaks_rejected{0};
    uint64_t policy_rejects_in{0};
    uint64_t policy_rejects_out{0};

    uint64_t effective_hop_cost_us() const noexcept {
        if (aigp && telemetry_routing && committed_data_rtt_us > 0) {
            return committed_data_rtt_us;
        }
        return link_cost_us;
    }

    uint16_t max_message_size() const noexcept {
        return neg_extended_msg ? kBgpExtendedMaxMessage : kBgpStandardMaxMessage;
    }

    bool is_ebgp(uint32_t local_asn) const noexcept {
        return remote_asn != local_asn;
    }
};

BgpEngine::BgpEngine(RouterConfig config,
                     std::shared_ptr<FibRouter> fib_router,
                     KernelRouteSync* route_sync,
                     RouteBackend* route_backend)
    : config_(std::move(config)),
      local_vll_(derive_virtual_link_local(config_.router_id).value_or(ip_stack::IpAddr{})),
      fib_router_(fib_router ? std::move(fib_router) : std::make_shared<FibRouter>()),
      route_sync_(route_sync),
      route_backend_(route_backend) {
    for (const auto& lnc : config_.neighbors) {
        auto s = std::make_unique<NeighborSession>();
        s->id = "link:" + lnc.link;
        s->sort_key = "0:" + lnc.link;
        s->is_link = true;
        s->link_name = lnc.link;
        s->remote_asn = lnc.remote_asn;
        s->cfg_keepalive_sec = lnc.keepalive_sec;
        s->cfg_hold_time_sec = lnc.hold_time_sec;
        s->allow_in_prefixes = lnc.allow_in_prefixes;
        s->allow_out_prefixes = lnc.allow_out_prefixes;
        s->max_prefixes = lnc.max_prefixes;
        s->local_pref = lnc.local_pref;
        s->local_pref_explicit = lnc.local_pref_explicit;
        s->local_role = lnc.local_role;
        s->strict_role = lnc.strict_role;
        s->route_reflector_client = lnc.route_reflector_client;
        s->cfg_add_path = lnc.add_path;
        s->add_path_max = lnc.add_path_max;
        s->import_policy = lnc.import_policy;
        s->export_policy = lnc.export_policy;
        s->aigp = lnc.aigp;
        s->telemetry_routing = lnc.telemetry_routing;
        s->strict_rpf = lnc.strict_rpf;
        s->link_cost_us = lnc.link_cost_us;
        s->next_hop_v4 = lnc.next_hop_v4;
        s->next_hop_v6 = lnc.next_hop_v6;
        link_sessions_[lnc.link] = s.get();
        sessions_.push_back(std::move(s));
    }

    for (const auto& enc : config_.external_neighbors) {
        auto ip = ip_stack::IpAddr::parse(enc.address);
        if (!ip.has_value()) continue;
        auto s = std::make_unique<NeighborSession>();
        s->id = "ext:" + ip->to_string() + ":" + std::to_string(enc.port);
        s->sort_key = "1:" + ip->to_string();
        s->is_link = false;
        s->ext_peer_ip = *ip;
        s->ext_port = enc.port;
        s->ext_passive = enc.passive;
        s->remote_asn = enc.remote_asn;
        s->cfg_keepalive_sec = enc.keepalive_sec;
        s->cfg_hold_time_sec = enc.hold_time_sec;
        s->allow_in_prefixes = enc.allow_in_prefixes;
        s->allow_out_prefixes = enc.allow_out_prefixes;
        s->max_prefixes = enc.max_prefixes;
        s->local_pref = enc.local_pref;
        s->local_pref_explicit = enc.local_pref_explicit;
        s->local_role = enc.local_role;
        s->strict_role = enc.strict_role;
        s->route_reflector_client = enc.route_reflector_client;
        s->cfg_add_path = enc.add_path;
        s->add_path_max = enc.add_path_max;
        s->import_policy = enc.import_policy;
        s->export_policy = enc.export_policy;
        s->aigp = enc.aigp;
        s->telemetry_routing = enc.telemetry_routing;
        s->strict_rpf = enc.strict_rpf;
        s->link_cost_us = enc.link_cost_us;
        s->next_hop_v4 = enc.next_hop_v4;
        s->next_hop_v6 = enc.next_hop_v6;
        sessions_.push_back(std::move(s));
    }
}

uint32_t BgpEngine::allocate_local_path_id_locked(const std::string& source_neighbor_id,
                                                  uint32_t remote_path_id) {
    if (source_neighbor_id.empty()) {
        return 1;  // Reserved local-origin Path Identifier
    }
    const auto key = std::make_pair(source_neighbor_id, remote_path_id);
    const auto it = local_path_ids_.find(key);
    if (it != local_path_ids_.end()) {
        return it->second;
    }
    uint32_t allocated = next_local_path_id_++;
    if (next_local_path_id_ < 2) {
        next_local_path_id_ = 2;
    }
    if (allocated < 2) {
        allocated = next_local_path_id_++;
    }
    local_path_ids_.emplace(key, allocated);
    return allocated;
}

size_t BgpEngine::local_path_id_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return local_path_ids_.size();
}

BgpEngine::~BgpEngine() {
    stop();
}

void BgpEngine::set_telemetry_hysteresis_hold(std::chrono::milliseconds hold) {
    std::lock_guard<std::mutex> lock(mutex_);
    telemetry_hold_ = hold;
}

bool BgpEngine::attach_peer_link(const std::string& link_name,
                                 std::shared_ptr<PeerLink> link,
                                 std::string& error) {
    if (!link) {
        error = "cannot attach null PeerLink for '" + link_name + "'";
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = link_sessions_.find(link_name);
    if (it == link_sessions_.end()) {
        error = "unknown BGP link neighbor '" + link_name + "'";
        return false;
    }
    NeighborSession* sess = it->second;
    if (sess->link && sess->link_retired) {
        sess->link_retired->store(true, std::memory_order_release);
    }
    sess->link_retired = std::make_shared<std::atomic<bool>>(false);
    sess->link = std::move(link);
    sess->latest_metrics = sess->link->metrics();
    sess->link->set_telemetry_enabled(sess->aigp && sess->telemetry_routing);
    routing_dirty_ = true;
    return true;
}

bool BgpEngine::setup_tcp_listener(std::string& error) {
    if (!config_.listen.has_value()) return true;
    auto bind_ip = ip_stack::IpAddr::parse(*config_.listen);
    if (!bind_ip.has_value()) {
        error = "invalid BGP listen address: " + *config_.listen;
        return false;
    }

    const int af = bind_ip->is_v4() ? AF_INET : AF_INET6;
    int fd = ::socket(af, SOCK_STREAM, 0);
    if (fd < 0) {
        error = std::string("socket(BGP listen) failed: ") + std::strerror(errno);
        return false;
    }
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (af == AF_INET6) {
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    }
    if (!set_nonblock_cloexec(fd)) {
        error = "failed to configure nonblocking BGP listener";
        ::close(fd);
        return false;
    }

    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (bind_ip->is_v4()) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(config_.listen_port);
        std::memcpy(&sin->sin_addr, bind_ip->bytes.data(), 4);
        slen = sizeof(sockaddr_in);
    } else {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(config_.listen_port);
        std::memcpy(&sin6->sin6_addr, bind_ip->bytes.data(), 16);
        slen = sizeof(sockaddr_in6);
    }

    if (::bind(fd, reinterpret_cast<sockaddr*>(&ss), slen) < 0) {
        error = std::string("bind(BGP listen) failed: ") + std::strerror(errno);
        ::close(fd);
        return false;
    }
    if (::listen(fd, 32) < 0) {
        error = std::string("listen(BGP listen) failed: ") + std::strerror(errno);
        ::close(fd);
        return false;
    }

    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        if (bound.ss_family == AF_INET) {
            bound_listen_port_.store(
                ntohs(reinterpret_cast<sockaddr_in*>(&bound)->sin_port),
                std::memory_order_release);
        } else if (bound.ss_family == AF_INET6) {
            bound_listen_port_.store(
                ntohs(reinterpret_cast<sockaddr_in6*>(&bound)->sin6_port),
                std::memory_order_release);
        }
    }
    listen_fd_ = fd;
    return true;
}

bool BgpEngine::start(std::string& error) {
    if (!validate_router_config(config_, error)) return false;
    if (running_.load(std::memory_order_acquire)) return true;

    int fds[2]{-1, -1};
    if (::pipe(fds) < 0 || !set_nonblock_cloexec(fds[0]) || !set_nonblock_cloexec(fds[1])) {
        if (fds[0] >= 0) ::close(fds[0]);
        if (fds[1] >= 0) ::close(fds[1]);
        error = "failed to create BGP event wakeup pipe";
        return false;
    }
    wake_read_fd_.store(fds[0], std::memory_order_release);
    wake_write_fd_.store(fds[1], std::memory_order_release);

    if (!setup_tcp_listener(error)) {
        const int rfd = wake_read_fd_.exchange(-1, std::memory_order_acq_rel);
        const int wfd = wake_write_fd_.exchange(-1, std::memory_order_acq_rel);
        if (rfd >= 0) ::close(rfd);
        if (wfd >= 0) ::close(wfd);
        return false;
    }

    stop_requested_.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        recompute_routing_locked();
    }

    running_.store(true, std::memory_order_release);
    loop_thread_ = CompactThread([this] { event_loop(); });
    wake_loop();
    return true;
}

void BgpEngine::execute_pending_channel_resets(
    const std::vector<PendingChannelReset>& resets) noexcept {
    for (const auto& item : resets) {
        if (item.link && item.link->bgp_channel().session_epoch() == item.expected_epoch) {
            item.link->bgp_channel().reset_session();
        }
    }
}

void BgpEngine::stop() {
    stop_requested_.store(true, std::memory_order_release);
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    wake_loop();
    if (loop_thread_.joinable()) {
        loop_thread_.join();
    }

    std::vector<PendingChannelReset> resets;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        for (auto& sp : sessions_) {
            if (sp->state == BgpFsmState::Established ||
                sp->state == BgpFsmState::OpenSent ||
                sp->state == BgpFsmState::OpenConfirm) {
                const auto cease = encode_bgp_notification(BgpErrorCode::Cease, 6);
                if (sp->tx_off == 0) {
                    sp->tx_buf.clear();
                }
                sp->tx_buf.insert(sp->tx_buf.end(), cease.begin(), cease.end());
                flush_session_tx(*sp, /*allow_teardown=*/false);
            }
            if (sp->link_retired) {
                sp->link_retired->store(true, std::memory_order_release);
            }
            close_collision_tcp_conn(*sp, /*send_collision_cease=*/false);
            teardown_session(*sp, /*reset_transport=*/false, now);
            if (sp->tcp_fd >= 0) {
                ::close(sp->tcp_fd);
                sp->tcp_fd = -1;
            }
        }
        loc_rib_.clear();
        ranked_rib_.clear();
        ecmp_links_rib_.clear();
        local_path_ids_.clear();
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        const int rfd = wake_read_fd_.exchange(-1, std::memory_order_acq_rel);
        if (rfd >= 0) {
            ::close(rfd);
        }
        const int wfd = wake_write_fd_.exchange(-1, std::memory_order_acq_rel);
        if (wfd >= 0) {
            ::close(wfd);
        }
        resets.swap(pending_channel_resets_);
    }
    execute_pending_channel_resets(resets);
}

void BgpEngine::wake_loop() noexcept {
    const int wfd = wake_write_fd_.load(std::memory_order_acquire);
    if (wfd < 0) return;
    if (!wake_pending_.exchange(true, std::memory_order_acq_rel)) {
        const uint8_t b = 1;
        if (::write(wfd, &b, 1) < 0) {}
    }
}

void BgpEngine::drain_wakeup_pipe() noexcept {
    wake_pending_.store(false, std::memory_order_release);
    const int rfd = wake_read_fd_.load(std::memory_order_acquire);
    if (rfd < 0) return;
    uint8_t scratch[64];
    while (::read(rfd, scratch, sizeof(scratch)) > 0) {
    }
}

void BgpEngine::on_link_state_change(const std::string& link_name,
                                     const LinkMetrics& snapshot) {
    if (stop_requested_.load(std::memory_order_acquire)) return;
    std::vector<PendingChannelReset> resets;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stop_requested_.load(std::memory_order_acquire)) return;
        const auto it = link_sessions_.find(link_name);
        if (it == link_sessions_.end()) return;
        NeighborSession* sess = it->second;
        const bool was_usable = is_link_data_usable(sess->latest_metrics);
        const bool now_usable = is_link_data_usable(snapshot);
        sess->latest_metrics = snapshot;

        const auto now = std::chrono::steady_clock::now();
        const bool cost_changed = update_telemetry_locked(*sess, snapshot, now);
        if (was_usable != now_usable || cost_changed) {
            routing_dirty_ = true;
            // Synchronously recompute Loc-RIB -> FibSnapshot -> KernelRouteSync and flush
            // BGP withdrawals/updates so both local and upstream failover complete immediately.
            recompute_routing_locked();
            sync_all_exports_locked();
            for (auto& sp : sessions_) {
                flush_session_tx(*sp);
            }
        }
        resets.swap(pending_channel_resets_);
    }
    execute_pending_channel_resets(resets);
    wake_loop();
}

void BgpEngine::notify_channel_event(const std::string& link_name) {
    (void)link_name;
    if (stop_requested_.load(std::memory_order_acquire)) return;
    wake_loop();
}

bool BgpEngine::update_telemetry_locked(NeighborSession& sess,
                                        const LinkMetrics& metrics,
                                        std::chrono::steady_clock::time_point now) {
    // Never inspect `control_rtt_us`; only `data_rtt_us` on AIGP+telemetry sessions is used.
    if (!sess.aigp || !sess.telemetry_routing || metrics.data_rtt_us == 0) {
        return false;
    }
    const uint64_t sample = metrics.data_rtt_us;
    if (sess.ewma_data_rtt_us == 0) {
        sess.ewma_data_rtt_us = sample;
    } else {
        sess.ewma_data_rtt_us = (sess.ewma_data_rtt_us * 7 + sample) / 8;
    }

    if (sess.committed_data_rtt_us == 0) {
        sess.committed_data_rtt_us = sess.ewma_data_rtt_us;
        sess.candidate_rtt_since.reset();
        return true;
    }

    const uint64_t diff =
        (sess.ewma_data_rtt_us > sess.committed_data_rtt_us)
            ? (sess.ewma_data_rtt_us - sess.committed_data_rtt_us)
            : (sess.committed_data_rtt_us - sess.ewma_data_rtt_us);

    const bool exceeds_threshold =
        (diff >= 5000ULL) && (diff * 5ULL >= sess.committed_data_rtt_us);
    if (!exceeds_threshold) {
        sess.candidate_rtt_since.reset();
        return false;
    }

    if (!sess.candidate_rtt_since.has_value()) {
        sess.candidate_rtt_since = now;
    }
    if (now - *sess.candidate_rtt_since >= telemetry_hold_) {
        sess.committed_data_rtt_us = sess.ewma_data_rtt_us;
        sess.candidate_rtt_since.reset();
        return true;
    }
    return false;
}

void BgpEngine::event_loop() {
    std::vector<pollfd> pfds;
    while (!stop_requested_.load(std::memory_order_acquire)) {
        pfds.clear();
        const int rfd = wake_read_fd_.load(std::memory_order_acquire);
        if (rfd >= 0) {
            pfds.push_back(pollfd{rfd, POLLIN, 0});
        }
        if (listen_fd_ >= 0) {
            pfds.push_back(pollfd{listen_fd_, POLLIN, 0});
        }

        int timeout_ms = 50;
        std::vector<PendingChannelReset> resets;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto now = std::chrono::steady_clock::now();

            if (listen_fd_ >= 0) {
                accept_pending_tcp_peers(now);
            }

            for (auto& sp : sessions_) {
                if (sp->is_link) {
                    drive_link_channel_session(*sp, now);
                } else {
                    drive_external_tcp_session(*sp, now);
                    drive_collision_tcp_conn(*sp, now);
                    if (sp->tcp_fd >= 0) {
                        short ev = POLLIN;
                        if (sp->tcp_connecting || sp->tx_off < sp->tx_buf.size()) {
                            ev = static_cast<short>(ev | POLLOUT);
                        }
                        pfds.push_back(pollfd{sp->tcp_fd, ev, 0});
                    }
                    if (sp->collision_conn.fd >= 0) {
                        short ev = POLLIN;
                        if (sp->collision_conn.tx_off < sp->collision_conn.tx_buf.size()) {
                            ev = static_cast<short>(ev | POLLOUT);
                        }
                        pfds.push_back(pollfd{sp->collision_conn.fd, ev, 0});
                    }
                }
                check_session_timers(*sp, now);
            }

            if (routing_dirty_) {
                recompute_routing_locked();
            }
            sync_all_exports_locked();
            for (auto& sp : sessions_) {
                flush_session_tx(*sp);
            }
            resets.swap(pending_channel_resets_);
        }
        execute_pending_channel_resets(resets);

        if (stop_requested_.load(std::memory_order_acquire)) break;
        if (!pfds.empty()) {
            const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
            if (rc > 0 && !pfds.empty() && pfds[0].fd == rfd &&
                (pfds[0].revents & POLLIN) != 0) {
                drain_wakeup_pipe();
            }
        }
    }
}

void BgpEngine::close_collision_tcp_conn(NeighborSession& sess,
                                         bool send_collision_cease) noexcept {
    if (sess.collision_conn.fd >= 0) {
        if (send_collision_cease) {
            const auto cease =
                encode_bgp_notification(BgpErrorCode::Cease, kBgpCeaseSubcodeCollisionResolution);
            send_raw_tcp_best_effort(sess.collision_conn.fd, cease);
        }
        ::close(sess.collision_conn.fd);
        sess.collision_conn.fd = -1;
    }
    sess.collision_conn.state = BgpFsmState::Idle;
    sess.collision_conn.local_sock_ip.reset();
    sess.collision_conn.rx_buf.clear();
    sess.collision_conn.tx_buf.clear();
    sess.collision_conn.tx_off = 0;
}

bool BgpEngine::promote_collision_tcp_conn(NeighborSession& sess,
                                           std::chrono::steady_clock::time_point now) {
    if (sess.is_link || sess.collision_conn.fd < 0) return false;
    if (sess.tcp_fd >= 0) {
        ::close(sess.tcp_fd);
        sess.tcp_fd = -1;
    }
    sess.tcp_fd = sess.collision_conn.fd;
    sess.collision_conn.fd = -1;
    sess.tcp_connecting = false;
    sess.tcp_is_outbound = false;
    sess.dial_failures = 0;
    sess.local_sock_ip = sess.collision_conn.local_sock_ip;
    sess.state = sess.collision_conn.state;
    sess.rx_buf = std::move(sess.collision_conn.rx_buf);
    sess.tx_buf = std::move(sess.collision_conn.tx_buf);
    sess.tx_off = sess.collision_conn.tx_off;
    sess.negotiated_hold_sec = (sess.cfg_hold_time_sec > 0) ? sess.cfg_hold_time_sec : 180;
    sess.negotiated_keepalive_sec = sess.cfg_keepalive_sec;
    sess.neg_extended_msg = false;
    sess.neg_add_path_rx_v4 = false;
    sess.neg_add_path_tx_v4 = false;
    sess.neg_add_path_rx_v6 = false;
    sess.neg_add_path_tx_v6 = false;
    sess.last_valid_bgp_rx = now;
    sess.last_bgp_tx = now;
    close_collision_tcp_conn(sess, /*send_collision_cease=*/false);

    flush_session_tx(sess);
    process_session_rx(sess, now);
    return true;
}

void BgpEngine::accept_pending_tcp_peers(std::chrono::steady_clock::time_point now) {
    while (listen_fd_ >= 0) {
        sockaddr_storage peer_ss{};
        socklen_t peer_len = sizeof(peer_ss);
        int cfd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&peer_ss), &peer_len);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }

        ip_stack::IpAddr src_ip;
        if (peer_ss.ss_family == AF_INET) {
            src_ip.family = 4;
            std::memcpy(src_ip.bytes.data(),
                        &reinterpret_cast<sockaddr_in*>(&peer_ss)->sin_addr, 4);
        } else if (peer_ss.ss_family == AF_INET6) {
            src_ip.family = 6;
            std::memcpy(src_ip.bytes.data(),
                        &reinterpret_cast<sockaddr_in6*>(&peer_ss)->sin6_addr, 16);
        }

        // Strict source-IP filtering against configured externalNeighbors.
        NeighborSession* matched = nullptr;
        for (auto& sp : sessions_) {
            if (!sp->is_link && sp->ext_peer_ip == src_ip) {
                matched = sp.get();
                break;
            }
        }
        if (matched == nullptr || !set_nonblock_cloexec(cfd)) {
            ::close(cfd);
            continue;
        }
        if (matched->state == BgpFsmState::Established) {
            // RFC 4271 §6.8: an already-Established session always wins over a new connection.
            const auto cease =
                encode_bgp_notification(BgpErrorCode::Cease, kBgpCeaseSubcodeCollisionResolution);
            send_raw_tcp_best_effort(cfd, cease);
            ::close(cfd);
            continue;
        }

        tune_tcp_socket(cfd);
        const auto accepted_local_ip = query_local_socket_ip(cfd);

        if (matched->tcp_fd < 0) {
            matched->tcp_fd = cfd;
            matched->tcp_connecting = false;
            matched->tcp_is_outbound = false;
            matched->local_sock_ip = accepted_local_ip;
            matched->rx_buf.clear();
            matched->tx_buf.clear();
            matched->tx_off = 0;
            start_bgp_open(*matched, now);
            continue;
        }

        // Existing non-Established TCP attempt is in flight: stage incoming connection for
        // RFC 4271 §6.8 / RFC 6286 §2.3 BGP Identifier collision resolution upon receiving OPEN!
        close_collision_tcp_conn(*matched, /*send_collision_cease=*/true);

        BgpOpenMessage open;
        open.version = kBgpVersion;
        open.hold_time_sec = matched->cfg_hold_time_sec;
        open.bgp_identifier = config_.router_id;
        open.capabilities.mp_ipv4_unicast = true;
        open.capabilities.mp_ipv6_unicast = true;
        open.capabilities.ext_nexthop_ipv4_via_ipv6 = true;
        open.capabilities.extended_message = true;
        open.capabilities.four_octet_asn = config_.asn;
        open.capabilities.add_path_ipv4 = matched->cfg_add_path;
        open.capabilities.add_path_ipv6 = matched->cfg_add_path;
        open.capabilities.link_local_nexthop = false;
        if (matched->remote_asn != config_.asn && matched->local_role.has_value()) {
            open.capabilities.bgp_role = matched->local_role;
        }

        matched->collision_conn.fd = cfd;
        matched->collision_conn.state = BgpFsmState::OpenSent;
        matched->collision_conn.local_sock_ip = accepted_local_ip;
        matched->collision_conn.rx_buf.clear();
        matched->collision_conn.tx_buf = encode_bgp_open(open);
        matched->collision_conn.tx_off = 0;
        matched->collision_conn.opened_at = now;
        drive_collision_tcp_conn(*matched, now);
    }
}

void BgpEngine::drive_collision_tcp_conn(NeighborSession& sess,
                                         std::chrono::steady_clock::time_point now) {
    if (sess.is_link || sess.collision_conn.fd < 0) return;

    if (sess.state == BgpFsmState::Established) {
        close_collision_tcp_conn(sess, /*send_collision_cease=*/true);
        return;
    }

    const auto hold_limit =
        std::chrono::seconds(sess.cfg_hold_time_sec > 0 ? sess.cfg_hold_time_sec : 30);
    if (now - sess.collision_conn.opened_at >= hold_limit) {
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }

    // 1. Flush pending OPEN bytes on the staged inbound collision socket.
    while (sess.collision_conn.tx_off < sess.collision_conn.tx_buf.size()) {
        const uint8_t* ptr = sess.collision_conn.tx_buf.data() + sess.collision_conn.tx_off;
        const size_t rem = sess.collision_conn.tx_buf.size() - sess.collision_conn.tx_off;
        const ssize_t w = ::send(sess.collision_conn.fd, ptr, rem,
#ifdef MSG_NOSIGNAL
                                 MSG_NOSIGNAL
#else
                                 0
#endif
        );
        if (w > 0) {
            sess.collision_conn.tx_off += static_cast<size_t>(w);
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
            return;
        }
    }
    if (sess.collision_conn.tx_off >= sess.collision_conn.tx_buf.size()) {
        sess.collision_conn.tx_buf.clear();
        sess.collision_conn.tx_off = 0;
    }

    // 2. Read inbound bytes waiting for the remote speaker's OPEN message.
    uint8_t chunk[4096];
    for (;;) {
        if (sess.collision_conn.fd < 0) return;
        const ssize_t n = ::recv(sess.collision_conn.fd, chunk, sizeof(chunk), 0);
        if (n > 0) {
            sess.collision_conn.rx_buf.insert(sess.collision_conn.rx_buf.end(), chunk, chunk + n);
            if (sess.collision_conn.rx_buf.size() > 2 * kBgpStandardMaxMessage) {
                close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
                return;
            }
        } else if (n == 0) {
            close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
            return;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
            return;
        }
    }

    if (sess.collision_conn.rx_buf.size() < kBgpHeaderSize) return;

    BgpErrorCode err_code = BgpErrorCode::MessageHeaderError;
    uint8_t err_sub = 1;
    std::vector<uint8_t> err_data;
    auto hdr = peek_bgp_frame_header(sess.collision_conn.rx_buf,
                                     /*extended_message_enabled=*/false,
                                     err_code, err_sub, err_data);
    if (!hdr.has_value()) {
        send_raw_tcp_best_effort(sess.collision_conn.fd,
                                 encode_bgp_notification(err_code, err_sub, err_data));
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }
    if (sess.collision_conn.rx_buf.size() < hdr->length) return;

    if (hdr->type != BgpMessageType::Open) {
        if (hdr->type != BgpMessageType::Notification) {
            send_raw_tcp_best_effort(
                sess.collision_conn.fd,
                encode_bgp_notification(BgpErrorCode::FiniteStateMachineError, 1));
        }
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }

    std::span<const uint8_t> open_frame(sess.collision_conn.rx_buf.data(), hdr->length);
    auto open = decode_bgp_open(open_frame, err_code, err_sub, err_data);
    if (!open.has_value()) {
        send_raw_tcp_best_effort(sess.collision_conn.fd,
                                 encode_bgp_notification(err_code, err_sub, err_data));
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }
    if (open->effective_asn() != sess.remote_asn) {
        send_raw_tcp_best_effort(sess.collision_conn.fd,
                                 encode_bgp_notification(BgpErrorCode::OpenMessageError, 2));
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }
    if (sess.remote_asn == config_.asn && open->bgp_identifier == config_.router_id) {
        send_raw_tcp_best_effort(sess.collision_conn.fd,
                                 encode_bgp_notification(BgpErrorCode::OpenMessageError, 3));
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        return;
    }
    if (sess.remote_asn != config_.asn && sess.local_role.has_value()) {
        if (open->capabilities.bgp_role_raw.has_value()) {
            if (!are_bgp_roles_compatible(*sess.local_role, *open->capabilities.bgp_role_raw)) {
                send_raw_tcp_best_effort(
                    sess.collision_conn.fd,
                    encode_bgp_notification(BgpErrorCode::OpenMessageError,
                                            kBgpOpenSubcodeRoleMismatch));
                close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
                return;
            }
        } else if (sess.strict_role) {
            send_raw_tcp_best_effort(
                sess.collision_conn.fd,
                encode_bgp_notification(BgpErrorCode::OpenMessageError,
                                        kBgpOpenSubcodeRoleMismatch));
            close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
            return;
        }
    }

    // If primary outbound socket finished TCP handshake in kernel during this tick, advance it
    // from Connect to OpenSent before evaluating RFC 4271 §6.8 collision rules.
    if (sess.tcp_fd >= 0 && sess.tcp_connecting) {
        pollfd pfd{sess.tcp_fd, POLLOUT, 0};
        if (::poll(&pfd, 1, 0) > 0) {
            int so_err = 0;
            socklen_t elen = sizeof(so_err);
            if (::getsockopt(sess.tcp_fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) == 0 &&
                so_err == 0) {
                sess.tcp_connecting = false;
                sess.dial_failures = 0;
                sess.local_sock_ip = query_local_socket_ip(sess.tcp_fd);
                start_bgp_open(sess, now);
            } else {
                ::close(sess.tcp_fd);
                sess.tcp_fd = -1;
                sess.tcp_connecting = false;
            }
        }
    }

    // RFC 4271 §6.8 / RFC 6286 §2.3 collision resolution:
    // - If primary is absent, still stuck in Connect, or also an inbound socket: inbound wins.
    // - If primary is outbound (in OpenSent/OpenConfirm) and collision_conn is inbound:
    //   keep the connection initiated by the speaker with the higher 4-octet BGP Identifier
    //   (tie-breaking on higher ASN per RFC 6286 §2.3).
    bool keep_primary_outbound = false;
    if (sess.tcp_fd >= 0 && !sess.tcp_connecting && sess.tcp_is_outbound) {
        const uint32_t local_id = config_.router_id.to_v4_host_u32();
        const uint32_t remote_id = open->bgp_identifier.to_v4_host_u32();
        keep_primary_outbound =
            (local_id != remote_id) ? (local_id > remote_id) : (config_.asn >= sess.remote_asn);
    }

    if (keep_primary_outbound) {
        close_collision_tcp_conn(sess, /*send_collision_cease=*/true);
        return;
    }

    // Inbound `collision_conn` wins: notify and close old primary socket, then promote
    // `collision_conn` (whose `rx_buf` begins with the validated OPEN frame).
    if (sess.tcp_fd >= 0 && !sess.tcp_connecting) {
        const auto cease =
            encode_bgp_notification(BgpErrorCode::Cease, kBgpCeaseSubcodeCollisionResolution);
        send_raw_tcp_best_effort(sess.tcp_fd, cease);
    }
    (void)promote_collision_tcp_conn(sess, now);
}

void BgpEngine::drive_external_tcp_session(NeighborSession& sess,
                                           std::chrono::steady_clock::time_point now) {
    if (sess.tcp_fd < 0) {
        if (sess.collision_conn.fd >= 0) {
            (void)promote_collision_tcp_conn(sess, now);
            return;
        }
        if (sess.ext_passive || now < sess.idle_hold_until || now < sess.next_dial_at) {
            return;
        }
        const int af = sess.ext_peer_ip.is_v4() ? AF_INET : AF_INET6;
        int fd = ::socket(af, SOCK_STREAM, 0);
        if (fd < 0 || !set_nonblock_cloexec(fd)) {
            if (fd >= 0) ::close(fd);
            sess.next_dial_at = now + std::chrono::milliseconds(500);
            return;
        }
        tune_tcp_socket(fd);

        sockaddr_storage ss{};
        socklen_t slen = 0;
        if (sess.ext_peer_ip.is_v4()) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(sess.ext_port);
            std::memcpy(&sin->sin_addr, sess.ext_peer_ip.bytes.data(), 4);
            slen = sizeof(sockaddr_in);
        } else {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(sess.ext_port);
            std::memcpy(&sin6->sin6_addr, sess.ext_peer_ip.bytes.data(), 16);
            slen = sizeof(sockaddr_in6);
        }

        const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&ss), slen);
        if (rc < 0 && errno != EINPROGRESS) {
            ::close(fd);
            const uint32_t shift = std::min<uint32_t>(sess.dial_failures++, 5u);
            sess.next_dial_at = now + std::chrono::milliseconds(200u << shift);
            return;
        }

        sess.tcp_fd = fd;
        sess.tcp_connecting = (rc < 0);
        sess.tcp_is_outbound = true;
        sess.connect_deadline = now + kTcpConnectRetryTimeout;
        sess.state = BgpFsmState::Connect;
        sess.rx_buf.clear();
        sess.tx_buf.clear();
        sess.tx_off = 0;
        if (!sess.tcp_connecting) {
            sess.local_sock_ip = query_local_socket_ip(fd);
            start_bgp_open(sess, now);
        }
        return;
    }

    if (sess.tcp_connecting) {
        pollfd pfd{sess.tcp_fd, POLLOUT, 0};
        if (::poll(&pfd, 1, 0) <= 0) {
            if (now >= sess.connect_deadline) {
                if (!promote_collision_tcp_conn(sess, now)) {
                    teardown_session(sess, /*reset_transport=*/true, now);
                    const uint32_t shift = std::min<uint32_t>(sess.dial_failures++, 5u);
                    sess.next_dial_at = now + std::chrono::milliseconds(200u << shift);
                }
            }
            return;
        }
        int so_err = 0;
        socklen_t elen = sizeof(so_err);
        if (::getsockopt(sess.tcp_fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) < 0 || so_err != 0) {
            if (!promote_collision_tcp_conn(sess, now)) {
                teardown_session(sess, /*reset_transport=*/true, now);
                const uint32_t shift = std::min<uint32_t>(sess.dial_failures++, 5u);
                sess.next_dial_at = now + std::chrono::milliseconds(200u << shift);
            }
            return;
        }
        sess.tcp_connecting = false;
        sess.dial_failures = 0;
        sess.local_sock_ip = query_local_socket_ip(sess.tcp_fd);
        start_bgp_open(sess, now);
    }

    flush_session_tx(sess);

    uint8_t chunk[8192];
    for (;;) {
        if (sess.tcp_fd < 0) break;
        const ssize_t n = ::recv(sess.tcp_fd, chunk, sizeof(chunk), 0);
        if (n > 0) {
            sess.rx_buf.insert(sess.rx_buf.end(), chunk, chunk + n);
            process_session_rx(sess, now);
            if (sess.rx_buf.size() > 2 * kBgpExtendedMaxMessage) {
                if (sess.state != BgpFsmState::Established &&
                    promote_collision_tcp_conn(sess, now)) {
                    break;
                }
                teardown_session(sess, /*reset_transport=*/true, now);
                break;
            }
        } else if (n == 0) {
            if (sess.state != BgpFsmState::Established &&
                promote_collision_tcp_conn(sess, now)) {
                break;
            }
            teardown_session(sess, /*reset_transport=*/true, now);
            break;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (sess.state != BgpFsmState::Established &&
                promote_collision_tcp_conn(sess, now)) {
                break;
            }
            teardown_session(sess, /*reset_transport=*/true, now);
            break;
        }
    }
}

void BgpEngine::drive_link_channel_session(NeighborSession& sess,
                                           std::chrono::steady_clock::time_point now) {
    if (!sess.link) return;
    const bool was_usable = is_link_data_usable(sess.latest_metrics);
    sess.latest_metrics = sess.link->metrics();
    const bool now_usable = is_link_data_usable(sess.latest_metrics);
    if (was_usable != now_usable || update_telemetry_locked(sess, sess.latest_metrics, now)) {
        routing_dirty_ = true;
    }

    BgpByteChannel& ch = sess.link->bgp_channel();
    const bool open = ch.session_open();
    const uint64_t epoch = ch.session_epoch();

    if (!open) {
        if (sess.channel_bound || sess.state != BgpFsmState::Idle) {
            // Immediate BGP session teardown and route withdrawal when session_open() is false!
            teardown_session(sess, /*reset_transport=*/false, now);
        }
        return;
    }

    if (!sess.channel_bound) {
        if (now < sess.idle_hold_until) return;
        sess.channel_bound = true;
        sess.bound_epoch = epoch;
        sess.rx_buf.clear();
        sess.tx_buf.clear();
        sess.tx_off = 0;
        start_bgp_open(sess, now);
    } else if (epoch != sess.bound_epoch) {
        // session_epoch() changed -> peer session restarted; tear down old state & routes
        // immediately and initiate a fresh BGP OPEN exchange on the new epoch!
        teardown_session(sess, /*reset_transport=*/false, now);
        sess.channel_bound = true;
        sess.bound_epoch = epoch;
        start_bgp_open(sess, now);
    }
    // Note: when `open == true && epoch == sess.bound_epoch`, hitless continuity preserves
    // `sess.rx_buf`, `sess.tx_buf`, `sess.state == Established`, and `sess.adj_rib_in`
    // WITHOUT refreshing `sess.last_valid_bgp_rx` (`HoldTimer`)!

    flush_session_tx(sess);

    uint8_t chunk[8192];
    for (;;) {
        if (!sess.channel_bound) break;
        const size_t n = ch.try_read(chunk);
        if (n == 0) break;
        sess.rx_buf.insert(sess.rx_buf.end(), chunk, chunk + n);
        process_session_rx(sess, now);
    }
}

void BgpEngine::flush_session_tx(NeighborSession& sess, bool allow_teardown) {
    if (sess.tx_off >= sess.tx_buf.size()) {
        sess.tx_buf.clear();
        sess.tx_off = 0;
        return;
    }

    bool fatal_send_error = false;
    if (sess.is_link) {
        if (sess.link && (sess.channel_bound || !allow_teardown)) {
            BgpByteChannel& ch = sess.link->bgp_channel();
            while (sess.tx_off < sess.tx_buf.size()) {
                const uint8_t* ptr = sess.tx_buf.data() + sess.tx_off;
                const size_t rem = sess.tx_buf.size() - sess.tx_off;
                const size_t w = ch.try_write(std::span<const uint8_t>(ptr, rem));
                if (w == 0) break;
                sess.tx_off += w;
            }
        }
    } else if (sess.tcp_fd >= 0 && !sess.tcp_connecting) {
        while (sess.tx_off < sess.tx_buf.size()) {
            const uint8_t* ptr = sess.tx_buf.data() + sess.tx_off;
            const size_t rem = sess.tx_buf.size() - sess.tx_off;
            const ssize_t w = ::send(sess.tcp_fd, ptr, rem,
#ifdef MSG_NOSIGNAL
                                     MSG_NOSIGNAL
#else
                                     0
#endif
            );
            if (w > 0) {
                sess.tx_off += static_cast<size_t>(w);
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else if (w < 0) {
                fatal_send_error = true;
                break;
            } else {
                break;
            }
        }
    }

    if (sess.tx_off >= sess.tx_buf.size()) {
        sess.tx_buf.clear();
        sess.tx_off = 0;
    } else if (sess.tx_off > 32768) {
        sess.tx_buf.erase(sess.tx_buf.begin(),
                          sess.tx_buf.begin() + static_cast<std::ptrdiff_t>(sess.tx_off));
        sess.tx_off = 0;
    }

    const size_t pending_bytes = sess.tx_buf.size() - sess.tx_off;
    if (allow_teardown && (fatal_send_error || pending_bytes > kMaxSessionTxBufferBytes)) {
        const auto now = std::chrono::steady_clock::now();
        teardown_session(sess, /*reset_transport=*/true, now);
        sess.idle_hold_until = now + std::chrono::milliseconds(500);
    }
}

void BgpEngine::start_bgp_open(NeighborSession& sess,
                               std::chrono::steady_clock::time_point now) {
    BgpOpenMessage open;
    open.version = kBgpVersion;
    open.hold_time_sec = sess.cfg_hold_time_sec;
    open.bgp_identifier = config_.router_id;
    open.capabilities.mp_ipv4_unicast = true;
    open.capabilities.mp_ipv6_unicast = true;
    open.capabilities.ext_nexthop_ipv4_via_ipv6 = true;
    open.capabilities.extended_message = true;
    open.capabilities.four_octet_asn = config_.asn;
    open.capabilities.add_path_ipv4 = sess.cfg_add_path;
    open.capabilities.add_path_ipv6 = sess.cfg_add_path;
    open.capabilities.link_local_nexthop = sess.is_link;
    if (sess.remote_asn != config_.asn && sess.local_role.has_value()) {
        open.capabilities.bgp_role = sess.local_role;
    }

    const auto frame = encode_bgp_open(open);
    sess.tx_buf.insert(sess.tx_buf.end(), frame.begin(), frame.end());

    sess.state = BgpFsmState::OpenSent;
    sess.negotiated_hold_sec = (sess.cfg_hold_time_sec > 0) ? sess.cfg_hold_time_sec : 180;
    sess.negotiated_keepalive_sec = sess.cfg_keepalive_sec;
    sess.neg_extended_msg = false;
    sess.neg_add_path_rx_v4 = false;
    sess.neg_add_path_tx_v4 = false;
    sess.neg_add_path_rx_v6 = false;
    sess.neg_add_path_tx_v6 = false;
    sess.last_valid_bgp_rx = now;
    sess.last_bgp_tx = now;
    flush_session_tx(sess);
}

void BgpEngine::process_session_rx(NeighborSession& sess,
                                   std::chrono::steady_clock::time_point now) {
    while (sess.rx_buf.size() >= kBgpHeaderSize) {
        BgpErrorCode err_code = BgpErrorCode::MessageHeaderError;
        uint8_t err_sub = 1;
        std::vector<uint8_t> err_data;
        auto hdr = peek_bgp_frame_header(sess.rx_buf, sess.neg_extended_msg,
                                         err_code, err_sub, err_data);
        if (!hdr.has_value()) {
            send_notification_and_reset(sess, err_code, err_sub, err_data, now);
            return;
        }
        if (sess.rx_buf.size() < hdr->length) {
            // Incomplete message: retain parser state across stream rebinds!
            return;
        }

        std::vector<uint8_t> frame(sess.rx_buf.begin(),
                                   sess.rx_buf.begin() + static_cast<std::ptrdiff_t>(hdr->length));
        sess.rx_buf.erase(sess.rx_buf.begin(),
                          sess.rx_buf.begin() + static_cast<std::ptrdiff_t>(hdr->length));

        if (hdr->type == BgpMessageType::Open) {
            handle_open_frame(sess, frame, now);
            if (sess.state == BgpFsmState::Idle) return;
        } else if (hdr->type == BgpMessageType::Keepalive) {
            if (sess.state == BgpFsmState::OpenConfirm) {
                sess.last_valid_bgp_rx = now;  // Valid BGP message refreshes HoldTimer
                sess.state = BgpFsmState::Established;
                close_collision_tcp_conn(sess, /*send_collision_cease=*/true);
                routing_dirty_ = true;
                recompute_routing_locked();
                sync_all_exports_locked();
            } else if (sess.state == BgpFsmState::Established) {
                sess.last_valid_bgp_rx = now;
            } else {
                send_notification_and_reset(sess, BgpErrorCode::FiniteStateMachineError,
                                            1, {}, now);
                return;
            }
        } else if (hdr->type == BgpMessageType::Update) {
            if (sess.state != BgpFsmState::Established) {
                send_notification_and_reset(sess, BgpErrorCode::FiniteStateMachineError,
                                            2, {}, now);
                return;
            }
            handle_update_frame(sess, frame, now);
            if (sess.state == BgpFsmState::Idle) return;
        } else if (hdr->type == BgpMessageType::Notification) {
            ++sess.notifications_received;
            const bool is_collision_cease =
                (frame.size() >= 21 &&
                 frame[19] == static_cast<uint8_t>(BgpErrorCode::Cease) &&
                 frame[20] == kBgpCeaseSubcodeCollisionResolution);
            if (sess.state != BgpFsmState::Established &&
                (is_collision_cease || sess.collision_conn.fd >= 0) &&
                promote_collision_tcp_conn(sess, now)) {
                return;
            }
            teardown_session(sess, /*reset_transport=*/true, now);
            sess.idle_hold_until = now + std::chrono::milliseconds(500);
            return;
        }
    }
}

void BgpEngine::handle_open_frame(NeighborSession& sess,
                                  std::span<const uint8_t> frame,
                                  std::chrono::steady_clock::time_point now) {
    if (sess.state != BgpFsmState::OpenSent) {
        send_notification_and_reset(sess, BgpErrorCode::FiniteStateMachineError, 1, {}, now);
        return;
    }

    BgpErrorCode err_code = BgpErrorCode::OpenMessageError;
    uint8_t err_sub = 0;
    std::vector<uint8_t> err_data;
    auto open = decode_bgp_open(frame, err_code, err_sub, err_data);
    if (!open.has_value()) {
        send_notification_and_reset(sess, err_code, err_sub, err_data, now);
        return;
    }

    if (open->effective_asn() != sess.remote_asn) {
        send_notification_and_reset(sess, BgpErrorCode::OpenMessageError,
                                    2 /* Bad Peer AS */, {}, now);
        return;
    }
    if (sess.remote_asn == config_.asn && open->bgp_identifier == config_.router_id) {
        send_notification_and_reset(sess, BgpErrorCode::OpenMessageError,
                                    3 /* Bad BGP Identifier */, {}, now);
        return;
    }

    // RFC 9234 §4.2: BGP Role capability agreement on eBGP sessions.
    sess.neg_remote_role.reset();
    if (sess.remote_asn != config_.asn) {
        if (sess.local_role.has_value()) {
            if (open->capabilities.bgp_role_raw.has_value()) {
                if (!are_bgp_roles_compatible(*sess.local_role,
                                              *open->capabilities.bgp_role_raw)) {
                    send_notification_and_reset(sess, BgpErrorCode::OpenMessageError,
                                                kBgpOpenSubcodeRoleMismatch, {}, now);
                    return;
                }
                sess.neg_remote_role = open->capabilities.bgp_role;
            } else if (sess.strict_role) {
                send_notification_and_reset(sess, BgpErrorCode::OpenMessageError,
                                            kBgpOpenSubcodeRoleMismatch, {}, now);
                return;
            }
        } else if (open->capabilities.bgp_role.has_value()) {
            sess.neg_remote_role = open->capabilities.bgp_role;
        }
    }

    sess.peer_router_id = open->bgp_identifier;
    sess.negotiated_hold_sec = std::min(sess.cfg_hold_time_sec, open->hold_time_sec);
    if (sess.negotiated_hold_sec == 0) {
        sess.negotiated_keepalive_sec = 0;
    } else {
        const uint16_t third = std::max<uint16_t>(1, sess.negotiated_hold_sec / 3);
        sess.negotiated_keepalive_sec = std::min(sess.cfg_keepalive_sec, third);
    }

    sess.neg_four_byte_asn = open->capabilities.four_octet_asn.has_value();
    sess.neg_extended_msg = open->capabilities.extended_message;
    sess.neg_mp_ipv4 = open->capabilities.mp_ipv4_unicast;
    sess.neg_mp_ipv6 = open->capabilities.mp_ipv6_unicast;
    sess.neg_rfc8950 = sess.neg_mp_ipv4 && open->capabilities.ext_nexthop_ipv4_via_ipv6;
    sess.neg_link_local_nh = sess.is_link && open->capabilities.link_local_nexthop;
    // RFC 7911 §4 directional negotiation: RX requires local Receive + peer Send;
    // TX requires local Send + peer Receive.
    sess.neg_add_path_rx_v4 = add_path_allows_rx(sess.cfg_add_path) &&
                              add_path_allows_tx(open->capabilities.add_path_ipv4);
    sess.neg_add_path_tx_v4 = add_path_allows_tx(sess.cfg_add_path) &&
                              add_path_allows_rx(open->capabilities.add_path_ipv4);
    sess.neg_add_path_rx_v6 = sess.neg_mp_ipv6 &&
                              add_path_allows_rx(sess.cfg_add_path) &&
                              add_path_allows_tx(open->capabilities.add_path_ipv6);
    sess.neg_add_path_tx_v6 = sess.neg_mp_ipv6 &&
                              add_path_allows_tx(sess.cfg_add_path) &&
                              add_path_allows_rx(open->capabilities.add_path_ipv6);

    sess.last_valid_bgp_rx = now;
    sess.state = BgpFsmState::OpenConfirm;

    const auto ka = encode_bgp_keepalive();
    sess.tx_buf.insert(sess.tx_buf.end(), ka.begin(), ka.end());
    sess.last_bgp_tx = now;
    sess.keepalive_wait_dur = std::chrono::milliseconds(0);
    flush_session_tx(sess);
}

void BgpEngine::handle_update_frame(NeighborSession& sess,
                                    std::span<const uint8_t> frame,
                                    std::chrono::steady_clock::time_point now) {
    BgpSessionEncodeParams params;
    params.is_ebgp = (sess.remote_asn != config_.asn);
    params.four_byte_asn = sess.neg_four_byte_asn;
    params.extended_message = sess.neg_extended_msg;
    params.add_path_ipv4 = sess.neg_add_path_rx_v4;
    params.add_path_ipv6 = sess.neg_add_path_rx_v6;

    DecodedBgpUpdate dec = decode_bgp_update(frame, params);
    if (dec.action == UpdateErrorAction::SessionReset) {
        send_notification_and_reset(sess, dec.notify_code, dec.notify_subcode,
                                    dec.notify_data, now);
        return;
    }

    // Valid (or RFC 7606 handled) BGP UPDATE refreshes HoldTimer.
    sess.last_valid_bgp_rx = now;
    ++sess.updates_received;
    sess.attribute_discard_count += dec.discarded_attributes;
    if (dec.action == UpdateErrorAction::TreatAsWithdraw) {
        ++sess.treat_as_withdraw_count;
    }

    bool rib_changed = false;

    // 1. Apply withdrawals first so replacement routes don't double-count against `max_prefixes`.
    for (const auto& wp : dec.withdrawn_paths) {
        const ip_stack::IpCidr w = canonicalize_cidr(wp.prefix);
        const AdjRibKey key{w, wp.path_id};
        const auto it = sess.adj_rib_in.find(key);
        if (it != sess.adj_rib_in.end()) {
            if (w.network.is_v4()) {
                if (sess.adj_in_v4_count > 0) --sess.adj_in_v4_count;
            } else {
                if (sess.adj_in_v6_count > 0) --sess.adj_in_v6_count;
            }
            sess.adj_rib_in.erase(it);
            rib_changed = true;
        }
    }

    // 2. Process reachable NLRIs (both classic IPv4 and MP_REACH_NLRI).
    auto admit_prefix = [&](const BgpNlriEntry& raw_entry,
                            const ip_stack::IpAddr& nh) -> bool {
        const ip_stack::IpCidr p = canonicalize_cidr(raw_entry.prefix);
        const AdjRibKey key{p, raw_entry.path_id};

        LearnedRoute lr;
        lr.prefix = p;
        lr.remote_path_id = raw_entry.path_id;
        lr.next_hop = nh;
        if (is_link_local_v6(nh)) {
            if (!sess.is_link) {
                // Reject link-local next hop on an unscoped external TCP session unless Cap 71.
                if (!sess.neg_link_local_nh) return true;
            }
            lr.next_hop_link_scope = sess.is_link ? sess.link_name : sess.id;
        }
        lr.from_ebgp = (sess.remote_asn != config_.asn);
        lr.from_rr_client = (!lr.from_ebgp && sess.route_reflector_client);
        const uint32_t eff_sess_lp = effective_neighbor_local_pref(
            sess.local_pref, sess.local_pref_explicit, sess.local_role);
        lr.local_pref = lr.from_ebgp
                            ? eff_sess_lp
                            : ((sess.local_pref_explicit || sess.local_pref != 100)
                                   ? sess.local_pref
                                   : dec.attrs.local_pref.value_or(100));
        lr.origin = dec.attrs.origin;
        lr.as_path = dec.attrs.as_path;
        lr.med = dec.attrs.med;
        if (sess.aigp && dec.attrs.aigp_metric.has_value()) {
            lr.received_aigp = dec.attrs.aigp_metric;
        }
        lr.communities = dec.attrs.communities;
        lr.large_communities = dec.attrs.large_communities;
        lr.otc = dec.attrs.otc;
        lr.originator_id = dec.attrs.originator_id;
        lr.cluster_list = dec.attrs.cluster_list;
        lr.sender_router_id = sess.peer_router_id;

        // RFC 9234 §5 Ingress OTC leak detection and missing-OTC stamping (IPv4/IPv6 Unicast).
        bool otc_leak = false;
        if (lr.from_ebgp && sess.local_role.has_value()) {
            const BgpRole remote_role = implied_remote_bgp_role(*sess.local_role);
            if (remote_role == BgpRole::Customer || remote_role == BgpRole::RsClient) {
                if (lr.otc.has_value()) {
                    otc_leak = true;
                }
            } else if (remote_role == BgpRole::Peer) {
                if (lr.otc.has_value() && *lr.otc != sess.remote_asn) {
                    otc_leak = true;
                } else if (!lr.otc.has_value()) {
                    lr.otc = sess.remote_asn;
                }
            } else if (remote_role == BgpRole::Provider || remote_role == BgpRole::Rs) {
                if (!lr.otc.has_value()) {
                    lr.otc = sess.remote_asn;
                }
            }
        }

        auto withdraw_existing_key = [&]() {
            const auto existing = sess.adj_rib_in.find(key);
            if (existing != sess.adj_rib_in.end()) {
                if (p.network.is_v4()) --sess.adj_in_v4_count;
                else --sess.adj_in_v6_count;
                sess.adj_rib_in.erase(existing);
                rib_changed = true;
            }
        };

        if (otc_leak || !validate_import_route_locked(sess, p, lr)) {
            if (otc_leak) {
                ++sess.route_leaks_rejected;
            }
            // If an updated advertisement for an existing path now violates policy/loop rules,
            // withdraw the previously accepted entry!
            withdraw_existing_key();
            return true;
        }

        if (sess.import_policy.has_value()) {
            RouteMapMutableRoute mut;
            mut.local_pref = lr.local_pref;
            mut.med = lr.med;
            mut.origin = lr.origin;
            mut.as_path = lr.as_path;
            mut.communities = lr.communities;
            mut.large_communities = lr.large_communities;
            mut.aigp_metric = lr.received_aigp;
            mut.otc = lr.otc;
            if (!apply_route_map(*sess.import_policy, RouteMapDirection::Import,
                                 config_.asn, sess.remote_asn, p, mut) ||
                as_path_contains(mut.as_path, config_.asn)) {
                ++sess.policy_rejects_in;
                withdraw_existing_key();
                return true;
            }
            lr.local_pref = mut.local_pref;
            lr.med = mut.med;
            lr.origin = mut.origin;
            lr.as_path = std::move(mut.as_path);
            lr.communities = std::move(mut.communities);
            lr.large_communities = std::move(mut.large_communities);
            if (sess.aigp || mut.aigp_metric.has_value()) {
                lr.received_aigp = mut.aigp_metric;
            }
        }

        const auto existing = sess.adj_rib_in.find(key);
        if (existing == sess.adj_rib_in.end()) {
            const size_t new_fam_count =
                (p.network.is_v4() ? sess.adj_in_v4_count : sess.adj_in_v6_count) + 1;
            if (sess.max_prefixes > 0 && new_fam_count > sess.max_prefixes) {
                // Enforce `max_prefixes` cap BEFORE publishing excess routes!
                std::vector<uint8_t> cease_data;
                push_u16(cease_data, p.network.is_v4() ? kAfiIpv4 : kAfiIpv6);
                cease_data.push_back(kSafiUnicast);
                push_u32(cease_data, sess.max_prefixes);
                send_notification_and_reset(sess, BgpErrorCode::Cease,
                                            1 /* Max Prefixes Reached */, cease_data, now);
                return false;
            }
            if (p.network.is_v4()) ++sess.adj_in_v4_count;
            else ++sess.adj_in_v6_count;
        }

        sess.adj_rib_in[key] = std::move(lr);
        rib_changed = true;
        return true;
    };

    if (!dec.classic_nlri_v4_paths.empty() && dec.attrs.next_hop_v4.has_value()) {
        for (const auto& entry : dec.classic_nlri_v4_paths) {
            if (!admit_prefix(entry, *dec.attrs.next_hop_v4)) return;
        }
    }

    if (!dec.attrs.mp_reach_paths.empty() && dec.attrs.mp_next_hop.has_value()) {
        const ip_stack::IpAddr& mp_nh = *dec.attrs.mp_next_hop;
        for (const auto& entry : dec.attrs.mp_reach_paths) {
            // IPv4 NLRI with IPv6 next hop requires negotiated RFC 8950!
            if (entry.prefix.network.is_v4() && mp_nh.is_v6() && !sess.neg_rfc8950) {
                continue;
            }
            if (entry.prefix.network.is_v6() && !sess.neg_mp_ipv6) {
                continue;
            }
            if (!admit_prefix(entry, mp_nh)) return;
        }
    }

    if (rib_changed) {
        routing_dirty_ = true;
        recompute_routing_locked();
        sync_all_exports_locked();
    }
}

void BgpEngine::check_session_timers(NeighborSession& sess,
                                     std::chrono::steady_clock::time_point now) {
    if (sess.state == BgpFsmState::Idle) return;
    if (sess.state == BgpFsmState::Connect) {
        if (!sess.is_link && sess.tcp_connecting && now >= sess.connect_deadline) {
            if (!promote_collision_tcp_conn(sess, now)) {
                teardown_session(sess, /*reset_transport=*/true, now);
                const uint32_t shift = std::min<uint32_t>(sess.dial_failures++, 5u);
                sess.next_dial_at = now + std::chrono::milliseconds(200u << shift);
            }
        }
        return;
    }

    if (sess.negotiated_hold_sec > 0) {
        const auto hold_dur = std::chrono::seconds(sess.negotiated_hold_sec);
        if (now - sess.last_valid_bgp_rx >= hold_dur) {
            send_notification_and_reset(sess, BgpErrorCode::HoldTimerExpired, 0, {}, now);
            return;
        }
    }

    if (sess.state == BgpFsmState::Established && sess.negotiated_keepalive_sec > 0) {
        // RFC 4271 §10: jitter each Keepalive interval uniformly in [0.75, 1.00] * KeepaliveTime
        // to prevent periodic heartbeat synchronization across idle links.
        if (sess.keepalive_wait_dur.count() <= 0) {
            thread_local std::mt19937_64 rng{std::random_device{}()};
            const int64_t base_ms = int64_t(sess.negotiated_keepalive_sec) * 1000;
            const int64_t lo_ms = std::max<int64_t>(1, (base_ms * 75) / 100);
            std::uniform_int_distribution<int64_t> dist(lo_ms, std::max<int64_t>(lo_ms, base_ms));
            sess.keepalive_wait_dur = std::chrono::milliseconds(dist(rng));
        }
        if (now - sess.last_bgp_tx >= sess.keepalive_wait_dur) {
            const auto ka = encode_bgp_keepalive();
            sess.tx_buf.insert(sess.tx_buf.end(), ka.begin(), ka.end());
            sess.last_bgp_tx = now;
            sess.keepalive_wait_dur = std::chrono::milliseconds(0);
            flush_session_tx(sess);
        }
    }
}

void BgpEngine::send_notification_and_reset(NeighborSession& sess,
                                            BgpErrorCode code,
                                            uint8_t subcode,
                                            std::span<const uint8_t> data,
                                            std::chrono::steady_clock::time_point now) {
    const auto notif = encode_bgp_notification(code, subcode, data);
    // If no partial frame has been transmitted yet, discard queued outbound UPDATEs so the
    // fatal NOTIFICATION fits into the channel/socket send buffer immediately before reset.
    if (sess.tx_off == 0) {
        sess.tx_buf.clear();
    }
    sess.tx_buf.insert(sess.tx_buf.end(), notif.begin(), notif.end());
    ++sess.notifications_sent;
    flush_session_tx(sess, /*allow_teardown=*/false);
    teardown_session(sess, /*reset_transport=*/true, now);
    sess.idle_hold_until = now + std::chrono::milliseconds(500);
}

void BgpEngine::teardown_session(NeighborSession& sess,
                                 bool reset_transport,
                                 std::chrono::steady_clock::time_point now) {
    (void)now;
    const bool had_routes = !sess.adj_rib_in.empty() || sess.state == BgpFsmState::Established;

    if (sess.is_link) {
        if (reset_transport && sess.link) {
            // Flush any queued bytes (such as NOTIFICATION) before scheduling the epoch-bound
            // channel reset, and bind the reset to the current channel epoch so a delayed reset
            // can never kill an already-reconnected session.
            flush_session_tx(sess, /*allow_teardown=*/false);
            const uint64_t expected_ep =
                sess.channel_bound ? sess.bound_epoch : sess.link->bgp_channel().session_epoch();
            pending_channel_resets_.push_back(PendingChannelReset{sess.link, expected_ep});
        }
        sess.channel_bound = false;
    } else {
        if (sess.tcp_fd >= 0) {
            flush_session_tx(sess, /*allow_teardown=*/false);
            ::close(sess.tcp_fd);
            sess.tcp_fd = -1;
        }
        close_collision_tcp_conn(sess, /*send_collision_cease=*/false);
        sess.tcp_connecting = false;
        sess.tcp_is_outbound = false;
        sess.local_sock_ip.reset();
    }

    sess.state = BgpFsmState::Idle;
    sess.neg_remote_role.reset();
    sess.neg_add_path_rx_v4 = false;
    sess.neg_add_path_tx_v4 = false;
    sess.neg_add_path_rx_v6 = false;
    sess.neg_add_path_tx_v6 = false;
    sess.rx_buf.clear();
    sess.tx_buf.clear();
    sess.tx_off = 0;
    sess.adj_rib_in.clear();
    sess.adj_in_v4_count = 0;
    sess.adj_in_v6_count = 0;
    sess.adj_rib_out.clear();

    if (had_routes && !stop_requested_.load(std::memory_order_acquire)) {
        routing_dirty_ = true;
        recompute_routing_locked();
        sync_all_exports_locked();
    }
}

bool BgpEngine::validate_import_route_locked(const NeighborSession& sess,
                                             const ip_stack::IpCidr& prefix,
                                             const LearnedRoute& route) const {
    // 1. Default-deny `allow_in_prefixes` (empty denies all; `/0` requires exact `/0` rule).
    if (!prefix_list_allows(sess.allow_in_prefixes, prefix)) {
        return false;
    }
    // 2. Reject bogon and reserved destination NLRIs (`127.0.0.0/8`, `224.0.0.0/4`,
    //    `ff00::/8`, `fe80::/10`, `::/1..::/128`, etc.) and invalid next-hop addresses.
    if (is_bogon_or_reserved_nlri(prefix) || is_invalid_bgp_next_hop_addr(route.next_hop)) {
        return false;
    }
    // 3. Reject AS_PATH loops (`local_asn` in AS_PATH) and on eBGP verify first AS == remote_asn
    //    (unless peering as an RS-Client with a transparent Route Server).
    if (as_path_contains(route.as_path, config_.asn)) {
        return false;
    }
    if (route.from_ebgp) {
        const bool remote_is_route_server =
            (sess.local_role == BgpRole::RsClient) ||
            (sess.neg_remote_role == BgpRole::Rs);
        if (!remote_is_route_server) {
            const auto lead_as = first_neighbor_as(route.as_path);
            if (!lead_as.has_value() || *lead_as != sess.remote_asn) {
                return false;
            }
        }
    }
    // 4. Reject RFC 4456 Route Reflector loops (`ORIGINATOR_ID` or `CLUSTER_LIST`).
    if (route.originator_id.has_value() && *route.originator_id == config_.router_id) {
        return false;
    }
    for (const auto& cid : route.cluster_list) {
        if (cid == config_.router_id) return false;
    }
    // 5. Reject next hops equal to our own local addresses.
    if (local_vll_.valid() && route.next_hop == local_vll_) {
        return false;
    }
    for (const auto& local_cidr : config_.effective_local_addresses()) {
        if (route.next_hop == local_cidr.network) return false;
        // Reject learned prefixes that hijack a local interface address (except `/0` default).
        if (prefix.prefix > 0 && prefix.network.family == local_cidr.network.family) {
            const ip_stack::IpCidr local_net = canonicalize_cidr(local_cidr);
            if (prefix == local_net ||
                (prefix.prefix >= local_net.prefix && prefix.contains(local_cidr.network))) {
                return false;
            }
        }
    }
    // 6. Reject conflicting local origins (`cfg.networks`).
    for (const auto& local_orig : config_.networks) {
        if (canonicalize_cidr(local_orig) == prefix) {
            return false;
        }
    }
    return true;
}

std::optional<BgpEngine::ResolvedCandidate> BgpEngine::resolve_candidate_locked(
    const NeighborSession& sess,
    const ip_stack::IpCidr& prefix,
    const LearnedRoute& route,
    const std::map<ip_stack::IpCidr, ResolvedCandidate, IpCidrLess>* direct_nh_rib) const {
    auto make_base = [&]() {
        ResolvedCandidate rc;
        rc.is_local_origin = false;
        rc.prefix = prefix;
        rc.remote_path_id = route.remote_path_id;
        rc.source_neighbor_id = sess.id;
        rc.local_pref = route.local_pref;
        rc.received_aigp = route.received_aigp;
        rc.as_path_len = compute_as_path_length(route.as_path);
        rc.as_path = route.as_path;
        rc.origin = route.origin;
        rc.med = route.med;
        rc.first_as = first_neighbor_as(route.as_path);
        rc.from_ebgp = route.from_ebgp;
        rc.from_rr_client = route.from_rr_client;
        const ip_stack::IpAddr eff_rid = route.originator_id.value_or(route.sender_router_id);
        rc.tie_router_id = eff_rid.is_v4() ? eff_rid.to_v4_host_u32() : UINT32_MAX;
        rc.cluster_list_len = route.cluster_list.size();
        rc.tie_neighbor_key = sess.sort_key;
        rc.original_next_hop = route.next_hop;
        rc.original_next_hop_scope = route.next_hop_link_scope;
        rc.communities = route.communities;
        rc.large_communities = route.large_communities;
        rc.otc = route.otc;
        rc.originator_id = route.originator_id;
        rc.cluster_list = route.cluster_list;
        rc.sender_router_id = route.sender_router_id;
        return rc;
    };

    auto make_peer_link_candidate = [&](const NeighborSession& egress_sess)
        -> std::optional<ResolvedCandidate> {
        if (egress_sess.state != BgpFsmState::Established || !egress_sess.link ||
            egress_sess.link_retired->load(std::memory_order_acquire) ||
            !is_link_data_usable(egress_sess.latest_metrics)) {
            return std::nullopt;
        }
        auto rc = make_base();
        rc.disposition = FibDisposition::PeerLink;
        rc.egress_link_name = egress_sess.link_name;
        rc.egress_peer_link = egress_sess.link;
        rc.egress_link_retired = egress_sess.link_retired;
        rc.next_hop_cost_us = egress_sess.effective_hop_cost_us();
        if (rc.received_aigp.has_value()) {
            rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
        }
        return rc;
    };

    const bool single_hop_ebgp = sess.is_ebgp(config_.asn) && !sess.multihop;

    // Case 1: Single-hop eBGP sessions MUST resolve `route.next_hop` strictly against `sess`
    // itself (the advertising neighbor's own PeerLink or direct shared on-link interface subnet),
    // never scanning unrelated `sessions_` or hijacking recursive next hops.
    if (single_hop_ebgp) {
        if (sess.is_link) {
            if (!route.next_hop_link_scope.empty() && route.next_hop_link_scope != sess.link_name) {
                return std::nullopt;
            }
            return make_peer_link_candidate(sess);
        }

        // External TCP single-hop eBGP neighbor:
        if (!route.next_hop_link_scope.empty() || !config_.tun.enabled) {
            return std::nullopt;
        }
        if (prefix.prefix > 0 && prefix.contains(route.next_hop)) {
            return std::nullopt;
        }
        if (route.next_hop != sess.ext_peer_ip) {
            // Third-party next hop on single-hop eBGP is valid ONLY when both the peer and the
            // advertised next hop reside directly on the same non-TUN L2 interface (no gateway).
            if (route_backend_ == nullptr || route.next_hop.family != sess.ext_peer_ip.family) {
                return std::nullopt;
            }
            std::string err1;
            std::string err2;
            const auto peer_path =
                route_backend_->resolve_underlay_path(sess.ext_peer_ip, config_.tun.name, err1);
            const auto nh_path =
                route_backend_->resolve_underlay_path(route.next_hop, config_.tun.name, err2);
            if (!peer_path.has_value() || !nh_path.has_value() ||
                peer_path->gateway.has_value() || nh_path->gateway.has_value() ||
                peer_path->interface_name.empty() ||
                peer_path->interface_name != nh_path->interface_name) {
                return std::nullopt;
            }
        }
        auto rc = make_base();
        rc.disposition = FibDisposition::HostGateway;
        rc.gateway = route.next_hop;
        rc.next_hop_cost_us = sess.effective_hop_cost_us();
        if (rc.received_aigp.has_value()) {
            rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
        }
        return rc;
    }

    // Case 2: Interface-scoped link-local next hop on iBGP / multihop session.
    if (!route.next_hop_link_scope.empty()) {
        const auto lit = link_sessions_.find(route.next_hop_link_scope);
        if (lit == link_sessions_.end()) return std::nullopt;
        return make_peer_link_candidate(*lit->second);
    }

    // Case 3: iBGP / recursive numbered next-hop resolution.
    // 3a. Consult non-default (`prefix > 0`), non-self-covering prefixes legitimately accepted
    //     into the preliminary direct Loc-RIB through import policy and best-path selection.
    if (direct_nh_rib != nullptr && !(prefix.prefix > 0 && prefix.contains(route.next_hop))) {
        const ResolvedCandidate* best_nh = nullptr;
        int best_plen = 0;
        for (const auto& [nh_pfx, nh_cand] : *direct_nh_rib) {
            if (nh_cand.is_local_origin || nh_pfx.prefix <= 0 || nh_pfx == prefix) continue;
            if (nh_pfx.network.family != route.next_hop.family) continue;
            if (nh_pfx.prefix > best_plen && nh_pfx.contains(route.next_hop)) {
                best_plen = nh_pfx.prefix;
                best_nh = &nh_cand;
            }
        }
        if (best_nh != nullptr) {
            if (best_nh->disposition == FibDisposition::PeerLink && best_nh->egress_peer_link) {
                if (best_nh->egress_link_retired &&
                    best_nh->egress_link_retired->load(std::memory_order_acquire)) {
                    return std::nullopt;
                }
                auto rc = make_base();
                rc.disposition = FibDisposition::PeerLink;
                rc.egress_link_name = best_nh->egress_link_name;
                rc.egress_peer_link = best_nh->egress_peer_link;
                rc.egress_link_retired = best_nh->egress_link_retired;
                rc.next_hop_cost_us = best_nh->next_hop_cost_us;
                if (rc.received_aigp.has_value()) {
                    rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
                }
                return rc;
            }
            if (best_nh->disposition == FibDisposition::HostGateway && config_.tun.enabled) {
                auto rc = make_base();
                rc.disposition = FibDisposition::HostGateway;
                rc.gateway = best_nh->gateway;
                rc.next_hop_cost_us = best_nh->next_hop_cost_us;
                if (rc.received_aigp.has_value()) {
                    rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
                }
                return rc;
            }
        }
    }

    // 3b. Check if another trusted iBGP PeerLink (`remote_asn == config_.asn`, NEVER eBGP!)
    //     directly originated routes with this numbered next hop or owns `peer_router_id`.
    if (!route.from_ebgp) {
        for (const auto& other_sp : sessions_) {
            if (other_sp.get() == &sess || !other_sp->is_link ||
                other_sp->is_ebgp(config_.asn) ||
                other_sp->state != BgpFsmState::Established) {
                continue;
            }
            bool matches_other_ibgp =
                (other_sp->peer_router_id.valid() && other_sp->peer_router_id == route.next_hop);
            if (!matches_other_ibgp) {
                for (const auto& [opfx, olr] : other_sp->adj_rib_in) {
                    (void)opfx;
                    if (olr.next_hop_link_scope.empty() &&
                        !olr.originator_id.has_value() &&
                        olr.cluster_list.empty() &&
                        olr.next_hop == route.next_hop) {
                        matches_other_ibgp = true;
                        break;
                    }
                }
            }
            if (matches_other_ibgp) {
                return make_peer_link_candidate(*other_sp);
            }
        }
    }

    // 3c. Direct iBGP PeerLink fallback (when no distinct downstream iBGP link owns `next_hop`).
    if (sess.is_link &&
        (!sess.next_hop_v4.has_value() || route.next_hop != *sess.next_hop_v4)) {
        // In Pass 1 (`direct_nh_rib == nullptr`), defer reflected routes (`originator_id` or
        // `cluster_list` present) until Pass 2 so direct routes populate `direct_nh_rib` first.
        if (direct_nh_rib == nullptr &&
            (route.originator_id.has_value() || !route.cluster_list.empty())) {
            return std::nullopt;
        }
        return make_peer_link_candidate(sess);
    }

    // Case 4: External BGP numbered next hop -> requires local TUN delivery (`tun.enabled`)
    // and an independent underlay host gateway (never resolving solely through the overlay!).
    if (!config_.tun.enabled) {
        return std::nullopt;
    }
    if (prefix.prefix > 0 && prefix.contains(route.next_hop)) {
        return std::nullopt;
    }
    const bool is_direct_ext_peer = (!sess.is_link && route.next_hop == sess.ext_peer_ip);
    if (!is_direct_ext_peer) {
        if (direct_nh_rib == nullptr && !route.from_ebgp) {
            // Defer recursive external iBGP next-hop lookup until Pass 2 checks `direct_nh_rib`.
            return std::nullopt;
        }
        if (route_backend_ != nullptr) {
            std::string err;
            auto upath = route_backend_->resolve_underlay_path(
                route.next_hop, config_.tun.name, err);
            if (!upath.has_value()) return std::nullopt;
        } else {
            return std::nullopt;
        }
    }

    auto rc = make_base();
    rc.disposition = FibDisposition::HostGateway;
    rc.gateway = route.next_hop;
    rc.next_hop_cost_us = sess.effective_hop_cost_us();
    if (rc.received_aigp.has_value()) {
        rc.total_aigp = sat_add_u64(*rc.received_aigp, rc.next_hop_cost_us);
    }
    return rc;
}

namespace {

int compare_pre_med(const auto& a, const auto& b) noexcept {
    if (a.is_local_origin != b.is_local_origin) {
        return a.is_local_origin ? -1 : 1;  // -1 means `a` is better
    }
    if (a.local_pref != b.local_pref) {
        return (a.local_pref > b.local_pref) ? -1 : 1;  // higher LOCAL_PREF wins
    }
    if (a.total_aigp.has_value() != b.total_aigp.has_value()) {
        return a.total_aigp.has_value() ? -1 : 1;  // RFC 7311 §3.3.1: AIGP beats non-AIGP
    }
    if (a.total_aigp.has_value() && *a.total_aigp != *b.total_aigp) {
        return (*a.total_aigp < *b.total_aigp) ? -1 : 1;  // lower AIGP cost wins
    }
    if (a.as_path_len != b.as_path_len) {
        return (a.as_path_len < b.as_path_len) ? -1 : 1;  // shorter AS_PATH wins
    }
    if (a.origin != b.origin) {
        return (a.origin < b.origin) ? -1 : 1;  // lower ORIGIN (IGP < EGP < INCOMPLETE) wins
    }
    return 0;
}

bool better_post_med(const auto& a, const auto& b) noexcept {
    if (a.from_ebgp != b.from_ebgp) return a.from_ebgp;  // eBGP over iBGP
    if (a.next_hop_cost_us != b.next_hop_cost_us) {
        return a.next_hop_cost_us < b.next_hop_cost_us;  // lower next-hop cost
    }
    if (a.tie_router_id != b.tie_router_id) {
        return a.tie_router_id < b.tie_router_id;  // lower BGP Identifier / ORIGINATOR_ID
    }
    if (a.cluster_list_len != b.cluster_list_len) {
        return a.cluster_list_len < b.cluster_list_len;  // shorter CLUSTER_LIST
    }
    if (a.tie_neighbor_key != b.tie_neighbor_key) {
        return a.tie_neighbor_key < b.tie_neighbor_key;  // deterministic neighbor address
    }
    return a.remote_path_id < b.remote_path_id;  // deterministic ADD-PATH tie-break
}

}  // namespace

void BgpEngine::recompute_routing_locked() {
    routing_dirty_ = false;
    std::map<ip_stack::IpCidr, std::vector<ResolvedCandidate>, IpCidrLess> local_origins_by_prefix;

    // 1. Originate `config_.networks` while a local delivery path (`tun`, `egress`, or
    //    `service_stack`) is active.
    if (config_.has_local_delivery()) {
        for (const auto& raw_net : config_.networks) {
            const ip_stack::IpCidr net = canonicalize_cidr(raw_net);
            if (!net.network.valid() || is_bogon_or_reserved_nlri(net)) continue;
            ResolvedCandidate rc;
            rc.is_local_origin = true;
            rc.prefix = net;
            rc.remote_path_id = 0;
            rc.local_path_id = 1;
            rc.disposition = FibDisposition::LocalTun;
            rc.local_pref = UINT32_MAX;
            rc.received_aigp = 0;
            rc.total_aigp = 0;
            rc.as_path_len = 0;
            rc.origin = 0;  // IGP
            rc.from_ebgp = false;
            rc.next_hop_cost_us = 0;
            rc.tie_router_id = config_.router_id.to_v4_host_u32();
            local_origins_by_prefix[net].push_back(std::move(rc));
        }
    }

    auto extract_best_index = [](const std::vector<ResolvedCandidate>& pool,
                                 const std::vector<uint8_t>& used,
                                 std::map<uint32_t, uint32_t>* min_med_out) -> size_t {
        size_t best_pre = pool.size();
        for (size_t i = 0; i < pool.size(); ++i) {
            if (used[i]) continue;
            if (best_pre == pool.size() || compare_pre_med(pool[i], pool[best_pre]) < 0) {
                best_pre = i;
            }
        }
        if (best_pre == pool.size()) return pool.size();

        std::vector<size_t> tied_idx;
        for (size_t i = 0; i < pool.size(); ++i) {
            if (!used[i] && compare_pre_med(pool[i], pool[best_pre]) == 0) {
                tied_idx.push_back(i);
            }
        }

        // Order-independent same-neighbor-AS MED filtering (RFC 4271 §9.1.2.2: missing MED == 0).
        std::map<uint32_t, uint32_t> min_med_by_as;
        for (size_t idx : tied_idx) {
            const auto& c = pool[idx];
            if (c.first_as.has_value()) {
                const uint32_t m = c.med.value_or(0);
                const auto it = min_med_by_as.find(*c.first_as);
                if (it == min_med_by_as.end() || m < it->second) {
                    min_med_by_as[*c.first_as] = m;
                }
            }
        }
        if (min_med_out != nullptr) {
            *min_med_out = min_med_by_as;
        }

        size_t win_idx = pool.size();
        for (size_t idx : tied_idx) {
            const auto& c = pool[idx];
            if (c.first_as.has_value() && c.med.value_or(0) > min_med_by_as[*c.first_as]) {
                continue;
            }
            if (win_idx == pool.size() || better_post_med(c, pool[win_idx])) {
                win_idx = idx;
            }
        }
        return win_idx;
    };

    // 2a. Pass 1: build direct non-default Loc-RIB winners so recursive iBGP next hops can only
    //     resolve onto an eBGP PeerLink if that covering prefix legitimately won Loc-RIB.
    std::map<ip_stack::IpCidr, std::vector<ResolvedCandidate>, IpCidrLess> direct_cands =
        local_origins_by_prefix;
    std::set<std::pair<std::string, uint32_t>> active_path_keys;
    for (const auto& sp : sessions_) {
        if (sp->state != BgpFsmState::Established) continue;
        for (const auto& [akey, lr] : sp->adj_rib_in) {
            active_path_keys.emplace(sp->id, lr.remote_path_id);
            auto resolved = resolve_candidate_locked(*sp, akey.prefix, lr, nullptr);
            if (resolved.has_value()) {
                direct_cands[akey.prefix].push_back(std::move(*resolved));
            }
        }
    }

    // Prune retired `(source_neighbor_id, remote_path_id)` entries so ADD-PATH `remote_path_id`
    // churn cannot accumulate unbounded memory past `max_prefixes`.
    for (auto it = local_path_ids_.begin(); it != local_path_ids_.end();) {
        if (active_path_keys.find(it->first) == active_path_keys.end()) {
            it = local_path_ids_.erase(it);
        } else {
            ++it;
        }
    }

    std::map<ip_stack::IpCidr, ResolvedCandidate, IpCidrLess> direct_nh_rib;
    for (const auto& [pfx, pool] : direct_cands) {
        if (pool.empty() || pfx.prefix <= 0) continue;
        std::vector<uint8_t> used(pool.size(), 0);
        const size_t win = extract_best_index(pool, used, nullptr);
        if (win < pool.size() && !pool[win].is_local_origin) {
            direct_nh_rib.emplace(pfx, pool[win]);
        }
    }

    // 2b. Pass 2: resolve all learned routes across Established sessions using `direct_nh_rib`.
    std::map<ip_stack::IpCidr, std::vector<ResolvedCandidate>, IpCidrLess> candidates_by_prefix =
        std::move(local_origins_by_prefix);
    for (const auto& sp : sessions_) {
        if (sp->state != BgpFsmState::Established) continue;
        for (const auto& [akey, lr] : sp->adj_rib_in) {
            auto resolved = resolve_candidate_locked(*sp, akey.prefix, lr, &direct_nh_rib);
            if (resolved.has_value()) {
                resolved->local_path_id = allocate_local_path_id_locked(sp->id, lr.remote_path_id);
                candidates_by_prefix[akey.prefix].push_back(std::move(*resolved));
            }
        }
    }

    // 3. Best-path ranking + Multi-Peer ECMP (`config_.max_paths`) selection per prefix.
    loc_rib_.clear();
    ranked_rib_.clear();
    ecmp_links_rib_.clear();
    std::map<ip_stack::IpCidr, std::vector<FibEcmpNextHop>, IpCidrLess> ecmp_legs_by_prefix;

    const uint32_t eff_max_paths = std::clamp<uint32_t>(config_.max_paths, 1, 64);

    for (auto& [pfx, cands] : candidates_by_prefix) {
        if (cands.empty()) continue;

        std::vector<uint8_t> used(cands.size(), 0);
        std::map<uint32_t, uint32_t> top_tier_min_med;
        std::vector<ResolvedCandidate> ranked;
        ranked.reserve(cands.size());

        for (size_t step = 0; step < cands.size(); ++step) {
            const size_t win =
                extract_best_index(cands, used, (step == 0) ? &top_tier_min_med : nullptr);
            if (win == cands.size()) break;
            used[win] = 1;
            ranked.push_back(cands[win]);
        }
        if (ranked.empty()) continue;

        const ResolvedCandidate& winner = ranked.front();
        loc_rib_.emplace(pfx, winner);

        if (winner.disposition == FibDisposition::PeerLink && winner.egress_peer_link) {
            std::vector<FibEcmpNextHop> legs;
            std::vector<std::string> leg_names;
            std::set<std::string> seen_links;
            for (const auto& cand : ranked) {
                if (legs.size() >= eff_max_paths) break;
                if (cand.disposition != FibDisposition::PeerLink || !cand.egress_peer_link) {
                    continue;
                }
                if (compare_pre_med(cand, winner) != 0) continue;
                if (cand.from_ebgp != winner.from_ebgp) continue;
                if (cand.next_hop_cost_us != winner.next_hop_cost_us) continue;
                if (cand.first_as.has_value()) {
                    const auto mit = top_tier_min_med.find(*cand.first_as);
                    if (mit != top_tier_min_med.end() && cand.med.value_or(0) > mit->second) {
                        continue;
                    }
                }
                if (!seen_links.insert(cand.egress_link_name).second) continue;

                FibEcmpNextHop leg;
                leg.neighbor_name = cand.egress_link_name;
                leg.peer_link = cand.egress_peer_link;
                leg.link_retired = cand.egress_link_retired;
                legs.push_back(std::move(leg));
                leg_names.push_back(cand.egress_link_name);
            }
            ecmp_legs_by_prefix.emplace(pfx, std::move(legs));
            ecmp_links_rib_.emplace(pfx, std::move(leg_names));
        }

        ranked_rib_.emplace(pfx, std::move(ranked));
    }

    // 4. Build and atomically publish immutable `FibSnapshot`.
    auto snap = std::make_shared<FibSnapshot>();

    std::optional<ip_stack::IpAddr> icmp_v4;
    std::optional<ip_stack::IpAddr> icmp_v6;
    if (config_.has_local_delivery()) {
        for (const auto& addr_cidr : config_.effective_local_addresses()) {
            if (!addr_cidr.network.valid()) continue;
            if (addr_cidr.network.is_v4() && !icmp_v4.has_value()) {
                icmp_v4 = addr_cidr.network;
            } else if (addr_cidr.network.is_v6() &&
                       !is_link_local_v6(addr_cidr.network) &&
                       !icmp_v6.has_value()) {
                icmp_v6 = addr_cidr.network;
            }

            // Local interface host `/32` or `/128` route + connected subnet.
            FibRouteEntry host_entry;
            host_entry.disposition = FibDisposition::LocalTun;
            host_entry.prefix =
                ip_stack::IpCidr{addr_cidr.network, addr_cidr.network.is_v4() ? 32 : 128};
            snap->add_route(std::move(host_entry));

            const ip_stack::IpCidr sub = canonicalize_cidr(addr_cidr);
            if (sub.prefix < (sub.network.is_v4() ? 32 : 128)) {
                FibRouteEntry sub_entry;
                sub_entry.disposition = FibDisposition::LocalTun;
                sub_entry.prefix = sub;
                snap->add_route(std::move(sub_entry));
            }
        }
    }
    snap->set_icmp_sources(icmp_v4, icmp_v6);

    std::vector<DesiredOverlayRoute> desired_host_routes;
    for (const auto& [pfx, best] : loc_rib_) {
        FibRouteEntry fe;
        fe.disposition = best.disposition;
        fe.prefix = pfx;
        fe.neighbor_name = best.egress_link_name;
        fe.peer_link = best.egress_peer_link;
        fe.link_retired = best.egress_link_retired;
        if (const auto lit = ecmp_legs_by_prefix.find(pfx); lit != ecmp_legs_by_prefix.end()) {
            fe.ecmp_legs = lit->second;
        }
        fe.gateway = best.gateway;
        snap->add_route(std::move(fe));

        // Export non-default learned routes to KernelRouteSync; 0.0.0.0/0 and ::/0 remain inside
        // user-space FibSnapshot without ever touching the host OS default gateway.
        if (!best.is_local_origin && pfx.prefix > 0) {
            DesiredOverlayRoute dor;
            dor.prefix = pfx;
            dor.resolves_to_peer = (best.disposition == FibDisposition::PeerLink);
            dor.gateway = (best.disposition == FibDisposition::HostGateway)
                              ? best.gateway
                              : std::nullopt;
            dor.egress_interface =
                (best.disposition == FibDisposition::PeerLink) ? config_.tun.name : std::string{};
            desired_host_routes.push_back(std::move(dor));
        }
    }

    // Populate per-neighbor ingress source-address validation tables (including accepted
    // alternate paths in `adj_rib_in` so asymmetric routing works when `strict_rpf == false`).
    for (const auto& sp : sessions_) {
        if (!sp->is_link) continue;
        NeighborIngressPolicy pol;
        pol.strict_rpf = sp->strict_rpf;
        pol.allow_in_prefixes = sp->allow_in_prefixes;
        if (sp->state == BgpFsmState::Established && sp->link &&
            !sp->link_retired->load(std::memory_order_acquire) &&
            is_link_data_usable(sp->latest_metrics)) {
            int32_t idx = 0;
            std::optional<ip_stack::IpCidr> prev_pfx;
            for (const auto& [akey, alr] : sp->adj_rib_in) {
                (void)alr;
                if (prev_pfx.has_value() && *prev_pfx == akey.prefix) continue;
                prev_pfx = akey.prefix;
                if (akey.prefix.network.is_v4()) {
                    pol.accepted_v4.insert(akey.prefix, idx++);
                } else if (akey.prefix.network.is_v6()) {
                    pol.accepted_v6.insert(akey.prefix, idx++);
                }
            }
        }
        snap->set_neighbor_ingress(sp->link_name, std::move(pol));
    }

    fib_router_->publish_snapshot(std::move(snap));

    if (route_sync_ != nullptr) {
        (void)route_sync_->reconcile(desired_host_routes);
    }
}

void BgpEngine::sync_all_exports_locked() {
    for (auto& sp : sessions_) {
        if (sp->state == BgpFsmState::Established) {
            sync_neighbor_exports_locked(*sp);
        }
    }
}

void BgpEngine::sync_neighbor_exports_locked(NeighborSession& target) {
    if (target.state != BgpFsmState::Established) return;

    // Do not advertise reachability across a PeerLink that lacks usable data capacity!
    const bool target_link_usable =
        !target.is_link ||
        (target.link && !target.link_retired->load(std::memory_order_acquire) &&
         is_link_data_usable(target.latest_metrics));

    const bool target_is_ebgp = (target.remote_asn != config_.asn);
    std::map<AdjRibKey, ExportedRouteSignature, AdjRibKeyLess> desired_out;

    if (target_link_usable && !target.allow_out_prefixes.empty()) {
        for (const auto& [pfx, ranked_cands] : ranked_rib_) {
            if (ranked_cands.empty()) continue;

            // Family capability guard.
            if (pfx.network.is_v6() && !target.neg_mp_ipv6) continue;

            // Explicit export allowlist & bogon guard.
            if (!prefix_list_allows(target.allow_out_prefixes, pfx)) continue;
            if (is_bogon_or_reserved_nlri(pfx)) continue;

            const bool use_add_path_tx =
                pfx.network.is_v4() ? target.neg_add_path_tx_v4 : target.neg_add_path_tx_v6;
            const size_t max_candidates_to_inspect =
                use_add_path_tx ? ranked_cands.size() : size_t(1);
            const size_t max_paths_to_export =
                use_add_path_tx ? static_cast<size_t>(std::clamp<uint32_t>(target.add_path_max, 1, 64))
                                : size_t(1);
            size_t exported_for_prefix = 0;

            for (size_t cidx = 0;
                 cidx < max_candidates_to_inspect && exported_for_prefix < max_paths_to_export;
                 ++cidx) {
                const ResolvedCandidate& best = ranked_cands[cidx];

                // Pure transit router suppresses any route it cannot forward.
                if (best.disposition == FibDisposition::Drop) continue;
                if (!config_.has_local_delivery() &&
                    best.disposition != FibDisposition::PeerLink) {
                    continue;
                }

                // Split horizon: never export a route back to the neighbor it was learned from.
                if (!best.is_local_origin && best.source_neighbor_id == target.id) continue;

                // iBGP mesh & RFC 4456 Route Reflection rules.
                const bool learned_from_ibgp = (!best.is_local_origin && !best.from_ebgp);
                const bool is_reflecting = (learned_from_ibgp && !target_is_ebgp);
                if (learned_from_ibgp && !target_is_ebgp) {
                    if (!best.from_rr_client && !target.route_reflector_client) {
                        continue;  // non-client iBGP -> non-client iBGP: do not reflect
                    }
                }

                // RFC 1997 (NO_EXPORT / NO_ADVERTISE / NO_EXPORT_SUBCONFED) & RFC 3765 (NOPEER).
                bool suppress_by_community = false;
                for (uint32_t comm : best.communities) {
                    if (comm == kBgpCommunityNoAdvertise) {
                        suppress_by_community = true;
                        break;
                    }
                    if (target_is_ebgp &&
                        (comm == kBgpCommunityNoExport ||
                         comm == kBgpCommunityNoExportSubconfed)) {
                        suppress_by_community = true;
                        break;
                    }
                    if (target_is_ebgp && comm == kBgpCommunityNoPeer &&
                        target.local_role.has_value()) {
                        const BgpRole target_remote = implied_remote_bgp_role(*target.local_role);
                        if (target_remote == BgpRole::Peer ||
                            target_remote == BgpRole::Rs ||
                            target_remote == BgpRole::RsClient) {
                            suppress_by_community = true;
                            break;
                        }
                    }
                }
                if (suppress_by_community) continue;

                // RFC 9234 §5 Egress OTC leak prevention and stamping (IPv4/IPv6 Unicast).
                std::optional<uint32_t> export_otc = best.otc;
                if (target_is_ebgp && target.local_role.has_value()) {
                    const BgpRole target_remote = implied_remote_bgp_role(*target.local_role);
                    // Egress (2): never propagate an OTC-marked route to Providers, Peers, or RSes.
                    if (export_otc.has_value() &&
                        (target_remote == BgpRole::Provider ||
                         target_remote == BgpRole::Peer ||
                         target_remote == BgpRole::Rs)) {
                        continue;
                    }
                    // Egress (1): stamp OTC = local ASN when advertising to Customer, Peer, or RS-Client.
                    if (!export_otc.has_value() &&
                        (target_remote == BgpRole::Customer ||
                         target_remote == BgpRole::Peer ||
                         target_remote == BgpRole::RsClient)) {
                        export_otc = config_.asn;
                    }
                }

                // Determine export Next Hop & whether next-hop-self rewrite applies:
                // Never export an interface-scoped / link-local next hop unchanged to another peer!
                const bool orig_nh_is_scoped =
                    !best.original_next_hop_scope.empty() ||
                    is_link_local_v6(best.original_next_hop);
                const bool rewrite_nh_to_self =
                    best.is_local_origin || target_is_ebgp || orig_nh_is_scoped ||
                    (pfx.network.is_v4() && target.next_hop_v4.has_value()) ||
                    (pfx.network.is_v6() && target.next_hop_v6.has_value());

                std::optional<ip_stack::IpAddr> export_nh;
                bool via_mp_reach = pfx.network.is_v6();

                if (!rewrite_nh_to_self) {
                    // Preserving numbered original next hop on iBGP / route reflection:
                    if (pfx.network.is_v4() && best.original_next_hop.is_v6()) {
                        if (!target.neg_rfc8950) continue;
                        via_mp_reach = true;
                    }
                    export_nh = best.original_next_hop;
                } else if (pfx.network.is_v4()) {
                    if (target.next_hop_v4.has_value()) {
                        export_nh = *target.next_hop_v4;
                        via_mp_reach = false;
                    } else if (target.is_link && target.neg_rfc8950) {
                        if (target.next_hop_v6.has_value() &&
                            (!is_link_local_v6(*target.next_hop_v6) || target.neg_link_local_nh)) {
                            export_nh = *target.next_hop_v6;
                            via_mp_reach = true;
                        } else if (target.neg_link_local_nh && local_vll_.valid()) {
                            export_nh = local_vll_;
                            via_mp_reach = true;
                        }
                    } else if (!target.is_link && target.local_sock_ip.has_value() &&
                               target.local_sock_ip->is_v4()) {
                        export_nh = *target.local_sock_ip;
                        via_mp_reach = false;
                    } else if (target.next_hop_v6.has_value() && target.neg_rfc8950 &&
                               (!is_link_local_v6(*target.next_hop_v6) ||
                                target.neg_link_local_nh)) {
                        export_nh = *target.next_hop_v6;
                        via_mp_reach = true;
                    }
                } else {  // IPv6 NLRI
                    if (target.next_hop_v6.has_value()) {
                        if (!is_link_local_v6(*target.next_hop_v6) || target.neg_link_local_nh) {
                            export_nh = *target.next_hop_v6;
                        }
                    } else if (target.is_link && target.neg_link_local_nh && local_vll_.valid()) {
                        export_nh = local_vll_;
                    } else if (!target.is_link && target.local_sock_ip.has_value() &&
                               target.local_sock_ip->is_v6() &&
                               (!is_link_local_v6(*target.local_sock_ip) ||
                                target.neg_link_local_nh)) {
                        export_nh = *target.local_sock_ip;
                    }
                    via_mp_reach = true;
                }

                // Suppress advertisement if no valid next hop exists for this family on `target`!
                if (!export_nh.has_value() || is_invalid_bgp_next_hop_addr(*export_nh)) {
                    continue;
                }

                // RFC 4456 Route Reflection loop check before policy evaluation
                std::optional<ip_stack::IpAddr> export_orig_id;
                std::vector<ip_stack::IpAddr> export_cluster_list;
                if (is_reflecting) {
                    const ip_stack::IpAddr orig_id =
                        best.originator_id.value_or(best.sender_router_id);
                    if (target.peer_router_id.valid() && orig_id == target.peer_router_id) {
                        continue;  // Do not reflect back to the route's originator!
                    }
                    export_orig_id = orig_id;
                    export_cluster_list.push_back(config_.router_id);
                    export_cluster_list.insert(export_cluster_list.end(),
                                               best.cluster_list.begin(),
                                               best.cluster_list.end());
                } else if (!target_is_ebgp && !best.is_local_origin) {
                    export_orig_id = best.originator_id;
                    export_cluster_list = best.cluster_list;
                }

                // Base AIGP before policy mutation
                std::optional<uint64_t> base_aigp;
                if (target.aigp) {
                    if (best.is_local_origin) {
                        base_aigp = 0;
                    } else if (rewrite_nh_to_self && best.total_aigp.has_value()) {
                        base_aigp = *best.total_aigp;
                    } else if (!rewrite_nh_to_self && best.received_aigp.has_value()) {
                        base_aigp = *best.received_aigp;
                    }
                }

                RouteMapMutableRoute mut;
                mut.local_pref = best.is_local_origin ? uint32_t(100) : best.local_pref;
                mut.med = best.med;
                mut.med_explicitly_set = false;
                mut.origin = best.origin;
                mut.as_path = best.as_path;
                mut.communities = best.communities;
                mut.large_communities = best.large_communities;
                mut.aigp_metric = base_aigp;
                mut.otc = export_otc;

                if (target.export_policy.has_value()) {
                    if (!apply_route_map(*target.export_policy, RouteMapDirection::Export,
                                         config_.asn, target.remote_asn, pfx, mut)) {
                        ++target.policy_rejects_out;
                        continue;
                    }
                }

                ExportedRouteSignature sig;
                sig.next_hop = *export_nh;
                sig.via_mp_reach = via_mp_reach;
                sig.origin = mut.origin;
                sig.communities = std::move(mut.communities);
                sig.large_communities = std::move(mut.large_communities);
                sig.otc = export_otc;
                sig.originator_id = export_orig_id;
                sig.cluster_list = std::move(export_cluster_list);

                // AS_PATH construction (policy prepends + standard 1-hop eBGP prepend)
                sig.as_path = std::move(mut.as_path);
                if (target_is_ebgp) {
                    if (!sig.as_path.empty() && sig.as_path.front().segment_type == 2 &&
                        sig.as_path.front().asns.size() < 255) {
                        sig.as_path.front().asns.insert(sig.as_path.front().asns.begin(),
                                                        config_.asn);
                    } else {
                        BgpAsPathSegment lead;
                        lead.segment_type = 2;
                        lead.asns.push_back(config_.asn);
                        sig.as_path.insert(sig.as_path.begin(), std::move(lead));
                    }
                }

                // LOCAL_PREF & MED
                if (!target_is_ebgp) {
                    sig.local_pref = mut.local_pref;
                    sig.med = mut.med;
                } else if (mut.med_explicitly_set) {
                    // Explicit outbound `setMed` emits MED on eBGP for inbound TE toward peer AS.
                    sig.med = mut.med;
                }

                // RFC 7311 AIGP export: suppress when disabled on target neighbor.
                if (target.aigp) {
                    sig.aigp_metric = mut.aigp_metric;
                }

                const uint32_t wire_path_id = use_add_path_tx ? best.local_path_id : uint32_t(0);
                desired_out.emplace(AdjRibKey{pfx, wire_path_id}, std::move(sig));
                ++exported_for_prefix;
            }
        }
    }

    BgpSessionEncodeParams enc_params;
    enc_params.is_ebgp = target_is_ebgp;
    enc_params.four_byte_asn = target.neg_four_byte_asn;
    enc_params.extended_message = target.neg_extended_msg;
    enc_params.add_path_ipv4 = target.neg_add_path_tx_v4;
    enc_params.add_path_ipv6 = target.neg_add_path_tx_v6;

    // 1. Emit withdrawals for `(prefix, path_id)` entries in `target.adj_rib_out` missing from `desired_out`.
    std::vector<BgpNlriEntry> withdraw_classic_v4;
    std::vector<BgpNlriEntry> withdraw_mp_v4;
    std::vector<BgpNlriEntry> withdraw_mp_v6;

    for (auto it = target.adj_rib_out.begin(); it != target.adj_rib_out.end();) {
        if (desired_out.find(it->first) == desired_out.end()) {
            const BgpNlriEntry entry{it->first.path_id, it->first.prefix};
            if (it->first.prefix.network.is_v6()) {
                withdraw_mp_v6.push_back(entry);
            } else if (it->second.via_mp_reach) {
                withdraw_mp_v4.push_back(entry);
            } else {
                withdraw_classic_v4.push_back(entry);
            }
            it = target.adj_rib_out.erase(it);
        } else {
            ++it;
        }
    }

    auto append_withdraw_batches = [&](const std::vector<BgpNlriEntry>& classic_v4,
                                       const std::vector<BgpNlriEntry>& mp_v4,
                                       const std::vector<BgpNlriEntry>& mp_v6) {
        if (!classic_v4.empty() || !mp_v6.empty()) {
            const auto frames =
                encode_bgp_withdraw_updates(classic_v4, mp_v6, kAfiIpv6, enc_params);
            const auto now_tx = std::chrono::steady_clock::now();
            for (const auto& msg : frames) {
                target.tx_buf.insert(target.tx_buf.end(), msg.begin(), msg.end());
                target.last_bgp_tx = now_tx;
                ++target.updates_sent;
            }
        }
        if (!mp_v4.empty()) {
            const auto frames = encode_bgp_withdraw_updates({}, mp_v4, kAfiIpv4, enc_params);
            const auto now_tx = std::chrono::steady_clock::now();
            for (const auto& msg : frames) {
                target.tx_buf.insert(target.tx_buf.end(), msg.begin(), msg.end());
                target.last_bgp_tx = now_tx;
                ++target.updates_sent;
            }
        }
    };

    append_withdraw_batches(withdraw_classic_v4, withdraw_mp_v4, withdraw_mp_v6);

    // 2. Emit announcements for new or changed `(prefix, path_id)` entries in `desired_out`.
    //    If a replacement UPDATE exceeds `target.max_message_size()` (or `4096 B` standard limit)
    //    and cannot be advertised, withdraw the previously advertised `adj_rib_out` entry so
    //    stale routes never linger on the peer.
    std::vector<BgpNlriEntry> fallback_withdraw_classic_v4;
    std::vector<BgpNlriEntry> fallback_withdraw_mp_v4;
    std::vector<BgpNlriEntry> fallback_withdraw_mp_v6;

    for (const auto& [key, sig] : desired_out) {
        if (target.tx_buf.size() - target.tx_off > kMaxSessionTxBufferBytes) {
            flush_session_tx(target);
            if (target.state != BgpFsmState::Established) {
                return;
            }
        }
        const auto prev = target.adj_rib_out.find(key);
        if (prev != target.adj_rib_out.end() && prev->second == sig) {
            continue;
        }

        BgpUpdateAttributes attrs;
        attrs.origin = sig.origin;
        attrs.as_path = sig.as_path;
        attrs.med = sig.med;
        attrs.local_pref = sig.local_pref;
        attrs.communities = sig.communities;
        attrs.large_communities = sig.large_communities;
        attrs.otc = sig.otc;
        attrs.originator_id = sig.originator_id;
        attrs.cluster_list = sig.cluster_list;
        attrs.aigp_metric = sig.aigp_metric;
        attrs.nlri_path_id = key.path_id;

        std::vector<ip_stack::IpCidr> classic_nlri;
        if (sig.via_mp_reach) {
            attrs.mp_next_hop = sig.next_hop;
            attrs.mp_reach_afi = key.prefix.network.is_v4() ? kAfiIpv4 : kAfiIpv6;
            attrs.mp_reach_nlri.push_back(key.prefix);
            attrs.mp_reach_paths.push_back(BgpNlriEntry{key.path_id, key.prefix});
        } else {
            attrs.next_hop_v4 = sig.next_hop;
            classic_nlri.push_back(key.prefix);
        }

        const auto msg = encode_bgp_update({}, {}, 0, attrs, classic_nlri, enc_params);
        if (!msg.empty() && msg.size() <= target.max_message_size()) {
            target.tx_buf.insert(target.tx_buf.end(), msg.begin(), msg.end());
            target.last_bgp_tx = std::chrono::steady_clock::now();
            ++target.updates_sent;
            target.adj_rib_out[key] = sig;
        } else if (prev != target.adj_rib_out.end()) {
            const BgpNlriEntry entry{key.path_id, key.prefix};
            if (key.prefix.network.is_v6()) {
                fallback_withdraw_mp_v6.push_back(entry);
            } else if (prev->second.via_mp_reach) {
                fallback_withdraw_mp_v4.push_back(entry);
            } else {
                fallback_withdraw_classic_v4.push_back(entry);
            }
            target.adj_rib_out.erase(prev);
        }
    }

    append_withdraw_batches(fallback_withdraw_classic_v4,
                            fallback_withdraw_mp_v4,
                            fallback_withdraw_mp_v6);
}

std::vector<NeighborStatusSnapshot> BgpEngine::neighbor_snapshots() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NeighborStatusSnapshot> out;
    out.reserve(sessions_.size());
    for (const auto& sp : sessions_) {
        NeighborStatusSnapshot ns;
        ns.id = sp->id;
        ns.link_name = sp->link_name;
        ns.remote_address = sp->is_link ? std::string{} : sp->ext_peer_ip.to_string();
        ns.remote_asn = sp->remote_asn;
        ns.fsm_state = sp->state;
        ns.is_link_neighbor = sp->is_link;
        ns.link_data_ready = sp->is_link && is_link_data_usable(sp->latest_metrics);
        ns.local_role = sp->local_role;
        ns.negotiated_remote_role = sp->neg_remote_role;
        ns.strict_role = sp->strict_role;
        ns.add_path_rx_v4 = sp->neg_add_path_rx_v4;
        ns.add_path_tx_v4 = sp->neg_add_path_tx_v4;
        ns.add_path_rx_v6 = sp->neg_add_path_rx_v6;
        ns.add_path_tx_v6 = sp->neg_add_path_tx_v6;
        ns.channel_epoch = sp->bound_epoch;
        ns.effective_hop_cost_us = sp->effective_hop_cost_us();
        ns.accepted_prefixes_v4 = sp->adj_in_v4_count;
        ns.accepted_prefixes_v6 = sp->adj_in_v6_count;
        ns.exported_prefixes = sp->adj_rib_out.size();
        ns.updates_received = sp->updates_received;
        ns.updates_sent = sp->updates_sent;
        ns.notifications_sent = sp->notifications_sent;
        ns.notifications_received = sp->notifications_received;
        ns.treat_as_withdraw_count = sp->treat_as_withdraw_count;
        ns.attribute_discard_count = sp->attribute_discard_count;
        ns.route_leaks_rejected = sp->route_leaks_rejected;
        ns.policy_rejects_in = sp->policy_rejects_in;
        ns.policy_rejects_out = sp->policy_rejects_out;
        out.push_back(std::move(ns));
    }
    return out;
}

std::vector<LocRibEntrySnapshot> BgpEngine::loc_rib_snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<LocRibEntrySnapshot> out;
    out.reserve(loc_rib_.size());
    for (const auto& [pfx, rc] : loc_rib_) {
        LocRibEntrySnapshot e;
        e.prefix = pfx;
        e.disposition = rc.disposition;
        e.source_neighbor = rc.source_neighbor_id;
        e.egress_link = rc.egress_link_name;
        if (const auto eit = ecmp_links_rib_.find(pfx); eit != ecmp_links_rib_.end()) {
            e.ecmp_links = eit->second;
        } else if (!rc.egress_link_name.empty()) {
            e.ecmp_links = {rc.egress_link_name};
        }
        e.next_hop = rc.is_local_origin ? std::nullopt
                                        : std::optional<ip_stack::IpAddr>(rc.original_next_hop);
        e.local_pref = rc.local_pref;
        e.total_aigp = rc.total_aigp;
        e.as_path_len = rc.as_path_len;
        e.origin = rc.origin;
        e.med = rc.med;
        e.otc = rc.otc;
        e.from_ebgp = rc.from_ebgp;
        out.push_back(std::move(e));
    }
    return out;
}

// --------------------------------------------------------- OverlayRouter ---

struct OverlayRouter::CallbackGate {
    std::atomic<bool> active{true};
    std::shared_ptr<FibRouter> fib;
    std::shared_ptr<RouteBackend> route_backend;
    std::shared_ptr<KernelRouteSync> route_sync;
    std::shared_ptr<BgpEngine> engine;
};

/// Client-only user-space L3/L4 adapter (`new_flow_fn = nullptr`) allowing `PortForwardManager`
/// to inject forwarded TCP/UDP packets directly into `FibRouter` without crossing the host OS
/// `TUN` descriptor. Intercepts return packets matching tracked port-forward 5-tuples while
/// passing all other `LocalTun` packets straight through to `inner_tun_`.
class OverlayRouter::OverlayForwardClientTun final : public TunDevice {
public:
    OverlayForwardClientTun(std::string name,
                            uint16_t mtu,
                            std::shared_ptr<TunDevice> inner_tun)
        : name_(std::move(name)),
          mtu_(mtu),
          inner_tun_(std::move(inner_tun)) {
        stack_ = std::make_unique<ip_stack::UserSpaceStack>(
            mtu_,
            [this](uint64_t, std::vector<uint8_t> ip_pkt) {
                this->emit_to_router(ip_pkt);
            },
            nullptr);

        tick_thread_ = CompactThread([this]() { this->tick_loop(); });
    }

    ~OverlayForwardClientTun() override {
        stop();
    }

    uint16_t mtu() const override { return inner_tun_ ? inner_tun_->mtu() : mtu_; }

    size_t read_packet(std::span<uint8_t> out) override {
        return inner_tun_ ? inner_tun_->read_packet(out) : 0;
    }

    bool write_packet(std::span<const uint8_t> ip_packet) override {
        if (stopped_.load(std::memory_order_acquire) || ip_packet.empty()) return false;
        if (stack_->consume_if_tracked(0, ip_packet.data(), ip_packet.size())) {
            return true;
        }
        if (inner_tun_) {
            return inner_tun_->write_packet(ip_packet);
        }
        // Handle ICMP Echo ping replies when `tun.enabled == false` while rejecting unsolicited L4.
        stack_->receive_ip_packet(0, ip_packet.data(), ip_packet.size());
        return true;
    }

    void set_packet_sink(PacketSinkFn sink) override {
        {
            std::lock_guard<std::mutex> lock(sink_mutex_);
            router_sink_ = sink;
        }
        if (inner_tun_) {
            inner_tun_->set_packet_sink(std::move(sink));
        }
    }

    std::string interface_name() const override {
        return inner_tun_ ? inner_tun_->interface_name() : name_;
    }

    void stop() override {
        if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
        {
            std::lock_guard<std::mutex> lock(sink_mutex_);
            router_sink_ = {};
        }
        {
            std::lock_guard<std::mutex> lock(tick_mutex_);
            tick_stop_ = true;
        }
        tick_cv_.notify_all();
        if (tick_thread_.joinable()) {
            tick_thread_.join();
        }
        if (stack_) {
            stack_->close_all();
        }
        if (inner_tun_) {
            inner_tun_->stop();
        }
    }

    std::shared_ptr<ip_stack::TunnelStream> dial_tcp(const ip_stack::IpAddr& local_ip,
                                                     const ip_stack::IpAddr& target_ip,
                                                     uint16_t target_port,
                                                     int connect_timeout_ms) {
        if (stopped_.load(std::memory_order_acquire) || !stack_) return nullptr;
        return stack_->dial_tcp(local_ip, target_ip, target_port, connect_timeout_ms);
    }

    std::shared_ptr<ip_stack::TunnelStream> open_udp(const ip_stack::IpAddr& local_ip,
                                                     const ip_stack::IpAddr& target_ip,
                                                     uint16_t target_port) {
        if (stopped_.load(std::memory_order_acquire) || !stack_) return nullptr;
        return stack_->open_udp(local_ip, target_ip, target_port);
    }

private:
    void emit_to_router(std::span<const uint8_t> pkt) {
        PacketSinkFn sink;
        {
            std::lock_guard<std::mutex> lock(sink_mutex_);
            sink = router_sink_;
        }
        if (sink) {
            sink(pkt);
        }
    }

    void tick_loop() {
        std::unique_lock<std::mutex> lock(tick_mutex_);
        while (!tick_stop_) {
            tick_cv_.wait_for(lock, std::chrono::milliseconds(10),
                              [this]() { return tick_stop_; });
            if (tick_stop_) break;
            lock.unlock();
            if (stack_) stack_->tick();
            lock.lock();
        }
    }

    std::string name_;
    uint16_t mtu_{1360};
    std::shared_ptr<TunDevice> inner_tun_;
    std::unique_ptr<ip_stack::UserSpaceStack> stack_;

    std::mutex sink_mutex_;
    PacketSinkFn router_sink_;

    std::mutex tick_mutex_;
    std::condition_variable tick_cv_;
    bool tick_stop_{false};
    CompactThread tick_thread_;
    std::atomic<bool> stopped_{false};
};

OverlayRouter::OverlayRouter(RouterConfig config)
    : OverlayRouter(std::move(config), Options{}) {}

OverlayRouter::OverlayRouter(RouterConfig config, Options options)
    : config_(std::move(config)),
      options_(std::move(options)),
      fib_router_(std::make_shared<FibRouter>(options_.icmp_rate_per_sec, options_.icmp_burst)) {}

OverlayRouter::~OverlayRouter() {
    stop();
}

std::shared_ptr<ip_stack::TunnelStream> OverlayRouter::dial_overlay_tcp(
    const ip_stack::IpAddr& target_ip,
    uint16_t target_port,
    int connect_timeout_ms) {
    if (!started_.load(std::memory_order_acquire) ||
        stopped_.load(std::memory_order_acquire) ||
        !forward_tun_ || !target_ip.valid() || target_port == 0) {
        return nullptr;
    }
    const auto& src = target_ip.is_v4() ? local_v4_ : local_v6_;
    if (!src.has_value()) return nullptr;
    return forward_tun_->dial_tcp(*src, target_ip, target_port, connect_timeout_ms);
}

std::shared_ptr<ip_stack::TunnelStream> OverlayRouter::open_overlay_udp(
    const ip_stack::IpAddr& target_ip,
    uint16_t target_port) {
    if (!started_.load(std::memory_order_acquire) ||
        stopped_.load(std::memory_order_acquire) ||
        !forward_tun_ || !target_ip.valid() || target_port == 0) {
        return nullptr;
    }
    const auto& src = target_ip.is_v4() ? local_v4_ : local_v6_;
    if (!src.has_value()) return nullptr;
    return forward_tun_->open_udp(*src, target_ip, target_port);
}

std::shared_ptr<ip_stack::TunnelStream> OverlayRouter::dial_overlay_candidates(
    const std::vector<std::string>& v4_ips,
    const std::vector<std::string>& v6_ips,
    uint16_t target_port,
    Transport transport,
    int connect_timeout_ms) {
    if (!started_.load(std::memory_order_acquire) ||
        stopped_.load(std::memory_order_acquire) ||
        !forward_tun_ || target_port == 0) {
        return nullptr;
    }
    auto fib = current_fib();
    if (!fib) return nullptr;

    std::vector<ip_stack::IpAddr> candidates;
    auto push_candidates = [&](const std::vector<std::string>& list, bool want_v4) {
        const auto& local_src = want_v4 ? local_v4_ : local_v6_;
        if (!local_src.has_value()) return;
        for (const auto& s : list) {
            auto ip = ip_stack::IpAddr::parse(s);
            if (!ip.has_value() || ip->is_v4() != want_v4) continue;
            if (is_unspecified_addr(*ip) || is_loopback_addr(*ip) ||
                is_multicast_or_broadcast_addr(*ip) || is_link_local_v6(*ip)) {
                continue;
            }
            const FibRouteEntry* route = fib->lookup(*ip);
            // Forward strictly to remote BGP peer routes (`PeerLink`), never local/drop.
            if (!route || route->disposition != FibDisposition::PeerLink) continue;
            candidates.push_back(*ip);
        }
    };
    push_candidates(v4_ips, true);
    push_candidates(v6_ips, false);

    for (const auto& dst_ip : candidates) {
        if (transport == Transport::Tcp) {
            auto s = dial_overlay_tcp(dst_ip, target_port, connect_timeout_ms);
            if (s) return s;
        } else {
            auto s = open_overlay_udp(dst_ip, target_port);
            if (s) return s;
        }
    }
    return nullptr;
}

bool OverlayRouter::add_peer_link(const std::string& link_name,
                                  std::shared_ptr<PeerLink> link,
                                  std::string& error) {
    if (started_.load(std::memory_order_acquire)) {
        error = "cannot add PeerLink after OverlayRouter::start()";
        return false;
    }
    if (!link) {
        error = "PeerLink is null";
        return false;
    }
    bool configured = false;
    for (const auto& n : config_.neighbors) {
        if (n.link == link_name) {
            configured = true;
            break;
        }
    }
    if (!configured) {
        error = "no BGP neighbor configured for link '" + link_name + "'";
        return false;
    }
    attached_links_[link_name] = std::move(link);
    return true;
}

bool OverlayRouter::start(std::string& error) {
    if (started_.load(std::memory_order_acquire)) return true;
    if (!validate_router_config(config_, error)) return false;

    local_v4_.reset();
    local_v6_.reset();
    for (const auto& cidr : config_.effective_local_addresses()) {
        if (!cidr.network.valid()) continue;
        if (cidr.network.is_v4() && !local_v4_.has_value()) {
            local_v4_ = cidr.network;
        } else if (cidr.network.is_v6() && !is_link_local_v6(cidr.network) &&
                   !local_v6_.has_value()) {
            local_v6_ = cidr.network;
        }
    }

    if (config_.forward_client_enabled && !local_v4_.has_value() && !local_v6_.has_value()) {
        error = "BGP port forwarding requires at least one local BGP interface or network address";
        return false;
    }

    // 1. Setup base TUN device (`MemoryTunDevice` when `tun.enabled == false` or custom injected;
    //    OS kernel TUN when `tun.enabled == true` and no custom TUN was injected).
    std::shared_ptr<TunDevice> base_tun;
    if (options_.custom_tun) {
        base_tun = options_.custom_tun;
        memory_tun_ = std::dynamic_pointer_cast<MemoryTunDevice>(base_tun);
    } else if (config_.tun.enabled) {
        auto os_tun = create_os_tun(config_.tun, error);
        if (!os_tun) return false;
        base_tun = std::shared_ptr<TunDevice>(std::move(os_tun));
        config_.tun.name = base_tun->interface_name();
    } else if (!config_.forward_client_enabled) {
        memory_tun_ = std::make_shared<MemoryTunDevice>(
            config_.tun.name.empty() ? "memtun0" : config_.tun.name, config_.tun.mtu);
        base_tun = memory_tun_;
    }

    if (config_.forward_client_enabled) {
        forward_tun_ = std::make_shared<OverlayForwardClientTun>(
            config_.tun.name.empty() ? "fwd0" : config_.tun.name,
            config_.tun.mtu,
            base_tun);
        tun_ = forward_tun_;
    } else {
        tun_ = base_tun;
    }

    if (config_.tun.name.empty() && tun_) {
        config_.tun.name = tun_->interface_name();
    }

    fib_router_->set_tun_device(tun_);

    // 2. Setup `KernelRouteSync` when an actual OS TUN is active (`tun.enabled && !custom_tun`)
    //    or when a custom `RouteBackend` was explicitly injected for route sync testing.
    if (options_.custom_route_backend) {
        route_backend_ = options_.custom_route_backend;
    } else if (config_.tun.enabled && !options_.custom_tun) {
        route_backend_ = create_os_route_backend(error);
        if (!route_backend_) {
            tun_->stop();
            return false;
        }
    }

    if (route_backend_) {
        route_sync_ = std::make_shared<KernelRouteSync>(route_backend_, tun_->interface_name());
        std::vector<ip_stack::IpAddr> endpoints = options_.protected_endpoints;
        for (const auto& ext : config_.external_neighbors) {
            if (auto eip = ip_stack::IpAddr::parse(ext.address); eip.has_value()) {
                endpoints.push_back(*eip);
            }
        }
        (void)route_sync_->set_protected_endpoints(endpoints);
    }

    // 3. Build `BgpEngine` and bind every attached `PeerLink`.
    engine_ = std::make_shared<BgpEngine>(config_, fib_router_,
                                          route_sync_.get(), route_backend_.get());
    for (const auto& [name, link] : attached_links_) {
        if (!engine_->attach_peer_link(name, link, error)) {
            if (route_sync_) route_sync_->stop();
            if (tun_) tun_->stop();
            return false;
        }
    }

    // Start engine FIRST (opening its wakeup pipe) before exposing asynchronous callbacks!
    if (!engine_->start(error)) {
        if (route_sync_) route_sync_->stop();
        if (tun_) tun_->stop();
        return false;
    }

    auto gate = std::make_shared<CallbackGate>();
    gate->active.store(true, std::memory_order_release);
    gate->fib = fib_router_;
    gate->route_backend = route_backend_;
    gate->route_sync = route_sync_;
    gate->engine = engine_;
    callback_gate_ = gate;

    if (tun_) {
        tun_->set_packet_sink([gate](std::span<const uint8_t> pkt) {
            if (!gate->active.load(std::memory_order_acquire)) return;
            gate->fib->on_tun_packet(pkt);
        });
    }

    for (const auto& [name, link] : attached_links_) {
        link->set_packet_sink([gate, name](std::span<const uint8_t> pkt) {
            if (!gate->active.load(std::memory_order_acquire)) return;
            gate->fib->on_peer_packet(name, pkt);
        });
        link->set_state_callback([gate, name](const LinkMetrics& m) {
            if (!gate->active.load(std::memory_order_acquire)) return;
            gate->engine->on_link_state_change(name, m);
        });
        link->bgp_channel().set_event_callback([gate, name]() {
            if (!gate->active.load(std::memory_order_acquire)) return;
            gate->engine->notify_channel_event(name);
        });
        engine_->notify_channel_event(name);
    }

    started_.store(true, std::memory_order_release);
    return true;
}

void OverlayRouter::stop() {
    if (!started_.load(std::memory_order_acquire)) return;
    if (stopped_.exchange(true, std::memory_order_acq_rel)) return;

    // 1. Disarm shared lifetime gate and clear callbacks first so in-flight link/TUN threads
    //    cannot UAF router components or trigger post-stop route re-publication.
    if (callback_gate_) {
        callback_gate_->active.store(false, std::memory_order_release);
    }
    if (tun_) {
        tun_->set_packet_sink({});
    }
    for (const auto& [name, link] : attached_links_) {
        (void)name;
        if (!link) continue;
        link->set_packet_sink({});
        link->set_state_callback({});
        link->bgp_channel().set_event_callback({});
    }

    // 2. Withdraw exports / send Cease and stop BGP event loop.
    if (engine_) {
        engine_->stop();
    }

    // 3. Remove owned host routes cleanly without touching unrelated RTPROT_BGP routes.
    if (route_sync_) {
        route_sync_->stop();
    }

    // 4. Release TUN device.
    if (tun_) {
        tun_->stop();
    }
}

bool OverlayRouter::set_protected_endpoints(const std::vector<ip_stack::IpAddr>& endpoints) {
    if (!route_sync_) return true;
    std::vector<ip_stack::IpAddr> merged = endpoints;
    for (const auto& ext : config_.external_neighbors) {
        if (auto eip = ip_stack::IpAddr::parse(ext.address); eip.has_value()) {
            merged.push_back(*eip);
        }
    }
    return route_sync_->set_protected_endpoints(merged);
}

}  // namespace kerlico::bgp
