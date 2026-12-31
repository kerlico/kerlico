#include "kerlico/bgp/route_sync.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __APPLE__
#include <net/if_dl.h>
#include <net/route.h>
#endif

#ifdef __linux__
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#endif

namespace kerlico::bgp {

// -------------------------------------------------------- MockRouteBackend ---

MockRouteBackend::MockRouteBackend() = default;

void MockRouteBackend::set_default_underlay_v4(std::string interface_name,
                                               std::optional<ip_stack::IpAddr> gateway) {
    std::lock_guard<std::mutex> lock(mutex_);
    default_v4_ = UnderlayPath{std::move(interface_name), gateway};
}

void MockRouteBackend::set_default_underlay_v6(std::string interface_name,
                                               std::optional<ip_stack::IpAddr> gateway) {
    std::lock_guard<std::mutex> lock(mutex_);
    default_v6_ = UnderlayPath{std::move(interface_name), gateway};
}

void MockRouteBackend::set_custom_underlay_for(const ip_stack::IpAddr& endpoint,
                                               UnderlayPath path) {
    std::lock_guard<std::mutex> lock(mutex_);
    custom_underlay_[endpoint] = std::move(path);
}

void MockRouteBackend::set_fail_underlay_for(const ip_stack::IpAddr& endpoint, bool fail) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (fail) {
        fail_underlay_.insert(endpoint);
    } else {
        fail_underlay_.erase(endpoint);
    }
}

void MockRouteBackend::set_fail_add_for_prefix(const ip_stack::IpCidr& prefix, bool fail) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto canon = canonicalize_cidr(prefix);
    if (fail) {
        fail_add_prefixes_.insert(canon);
    } else {
        fail_add_prefixes_.erase(canon);
    }
}

void MockRouteBackend::seed_unrelated_route(const OwnedRouteKey& key, uint8_t protocol_tag) {
    std::lock_guard<std::mutex> lock(mutex_);
    OwnedRouteKey norm = key;
    norm.prefix = canonicalize_cidr(norm.prefix);
    table_.push_back(InstalledEntry{norm, /*owned_by_sync=*/false, protocol_tag});
}

std::optional<UnderlayPath> MockRouteBackend::resolve_underlay_path(
    const ip_stack::IpAddr& endpoint,
    const std::string& tun_interface,
    std::string& error) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (fail_underlay_.count(endpoint) > 0) {
        error = "mock underlay lookup failed for " + endpoint.to_string();
        return std::nullopt;
    }
    const auto it = custom_underlay_.find(endpoint);
    if (it != custom_underlay_.end()) {
        if (it->second.interface_name == tun_interface) {
            error = "underlay path resolves into TUN interface " + tun_interface;
            return std::nullopt;
        }
        return it->second;
    }
    const auto& def = endpoint.is_v4() ? default_v4_ : default_v6_;
    if (!def.has_value()) {
        error = "no non-TUN underlay gateway configured for " + endpoint.to_string();
        return std::nullopt;
    }
    if (def->interface_name == tun_interface || def->interface_name.empty()) {
        error = "default underlay gateway points into TUN interface";
        return std::nullopt;
    }
    return *def;
}

bool MockRouteBackend::add_route(const OwnedRouteKey& route, RouteKind kind, std::string& error) {
    std::lock_guard<std::mutex> lock(mutex_);
    OwnedRouteKey norm = route;
    norm.prefix = canonicalize_cidr(norm.prefix);

    if (fail_add_prefixes_.count(norm.prefix) > 0) {
        error = "mock kernel rejected route installation for " +
                norm.prefix.network.to_string() + "/" + std::to_string(norm.prefix.prefix);
        return false;
    }

    // Refuse overwriting any pre-existing route in the same table with the same prefix & priority
    // (mirrors Linux NLM_F_CREATE | NLM_F_EXCL and macOS RTM_ADD EEXIST semantics).
    for (const auto& existing : table_) {
        if (existing.key.table == norm.table &&
            existing.key.prefix == norm.prefix &&
            existing.key.priority == norm.priority) {
            error = "EEXIST: refusing to overwrite pre-existing route for " +
                    norm.prefix.network.to_string() + "/" + std::to_string(norm.prefix.prefix);
            return false;
        }
    }

    table_.push_back(InstalledEntry{norm, /*owned_by_sync=*/true, /*RTPROT_BGP=*/186});
    ops_.push_back(RecordedOp{OpType::Add, kind, norm});
    return true;
}

bool MockRouteBackend::delete_route(const OwnedRouteKey& route, std::string& error) {
    std::lock_guard<std::mutex> lock(mutex_);
    OwnedRouteKey norm = route;
    norm.prefix = canonicalize_cidr(norm.prefix);

    for (auto it = table_.begin(); it != table_.end(); ++it) {
        if (it->key == norm) {
            const RouteKind kind =
                it->key.gateway.has_value() ? RouteKind::UnderlayBypass : RouteKind::OverlayPeer;
            table_.erase(it);
            ops_.push_back(RecordedOp{OpType::Delete, kind, norm});
            return true;
        }
    }
    error = "ESRCH: owned route not found in mock table";
    return false;
}

bool MockRouteBackend::has_route(const OwnedRouteKey& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    OwnedRouteKey norm = key;
    norm.prefix = canonicalize_cidr(norm.prefix);
    for (const auto& e : table_) {
        if (e.key == norm) return true;
    }
    return false;
}

bool MockRouteBackend::has_prefix(const ip_stack::IpCidr& prefix) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto canon = canonicalize_cidr(prefix);
    for (const auto& e : table_) {
        if (e.key.prefix == canon) return true;
    }
    return false;
}

std::vector<MockRouteBackend::InstalledEntry> MockRouteBackend::all_routes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return table_;
}

std::vector<MockRouteBackend::RecordedOp> MockRouteBackend::recorded_ops() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return ops_;
}

void MockRouteBackend::clear_recorded_ops() {
    std::lock_guard<std::mutex> lock(mutex_);
    ops_.clear();
}

// ------------------------------------------------- OS Kernel RouteBackend ---

namespace {

#ifdef __APPLE__

size_t darwin_sa_roundup(size_t len) noexcept {
    return (len > 0) ? (1 + ((len - 1) | (sizeof(uint32_t) - 1))) : sizeof(uint32_t);
}

class PfRouteBackend final : public RouteBackend {
public:
    PfRouteBackend() = default;

    std::optional<UnderlayPath> resolve_underlay_path(
        const ip_stack::IpAddr& endpoint,
        const std::string& tun_interface,
        std::string& error) override {
        if (!endpoint.valid()) {
            error = "invalid endpoint IP";
            return std::nullopt;
        }
        int fd = ::socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
        if (fd < 0) {
            error = std::string("socket(PF_ROUTE) failed: ") + std::strerror(errno);
            return std::nullopt;
        }

        struct {
            rt_msghdr hdr;
            uint8_t space[512];
        } msg{};

        const uint32_t seq = ++seq_;
        const pid_t pid = ::getpid();
        msg.hdr.rtm_version = RTM_VERSION;
        msg.hdr.rtm_type = RTM_GET;
        msg.hdr.rtm_flags = RTF_UP | RTF_HOST;
        msg.hdr.rtm_addrs = RTA_DST | RTA_IFP;
        msg.hdr.rtm_pid = pid;
        msg.hdr.rtm_seq = static_cast<int>(seq);

        size_t off = 0;
        auto append_sa = [&](const sockaddr* sa) {
            const size_t len = sa->sa_len;
            const size_t aligned = darwin_sa_roundup(len);
            std::memcpy(msg.space + off, sa, len);
            off += aligned;
        };

        if (endpoint.is_v4()) {
            sockaddr_in sin{};
            sin.sin_len = sizeof(sin);
            sin.sin_family = AF_INET;
            std::memcpy(&sin.sin_addr, endpoint.bytes.data(), 4);
            append_sa(reinterpret_cast<const sockaddr*>(&sin));
        } else {
            sockaddr_in6 sin6{};
            sin6.sin6_len = sizeof(sin6);
            sin6.sin6_family = AF_INET6;
            std::memcpy(&sin6.sin6_addr, endpoint.bytes.data(), 16);
            append_sa(reinterpret_cast<const sockaddr*>(&sin6));
        }

        sockaddr_dl sdl{};
        sdl.sdl_len = sizeof(sdl);
        sdl.sdl_family = AF_LINK;
        append_sa(reinterpret_cast<const sockaddr*>(&sdl));

        msg.hdr.rtm_msglen = static_cast<u_short>(sizeof(rt_msghdr) + off);
        if (::write(fd, &msg, msg.hdr.rtm_msglen) < 0) {
            error = std::string("PF_ROUTE RTM_GET failed: ") + std::strerror(errno);
            ::close(fd);
            return std::nullopt;
        }

        uint8_t buf[1024]{};
        UnderlayPath out;
        bool found = false;
        for (int tries = 0; tries < 8; ++tries) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n < static_cast<ssize_t>(sizeof(rt_msghdr))) break;
            const auto* rtm = reinterpret_cast<const rt_msghdr*>(buf);
            if (rtm->rtm_seq != static_cast<int>(seq) || rtm->rtm_pid != pid) continue;
            if (rtm->rtm_errno != 0) {
                error = std::string("RTM_GET error: ") + std::strerror(rtm->rtm_errno);
                break;
            }
            if (rtm->rtm_index != 0) {
                char ifbuf[IFNAMSIZ]{};
                if (::if_indextoname(rtm->rtm_index, ifbuf) != nullptr) {
                    out.interface_name = ifbuf;
                }
            }
            const uint8_t* p = buf + sizeof(rt_msghdr);
            const uint8_t* end = buf + std::min<size_t>(static_cast<size_t>(n), rtm->rtm_msglen);
            for (int bit = 0; bit < RTAX_MAX && p + sizeof(sockaddr) <= end; ++bit) {
                if ((rtm->rtm_addrs & (1 << bit)) == 0) continue;
                const auto* sa = reinterpret_cast<const sockaddr*>(p);
                if (bit == RTAX_GATEWAY && (rtm->rtm_flags & RTF_GATEWAY) != 0) {
                    if (sa->sa_family == AF_INET && sa->sa_len >= sizeof(sockaddr_in)) {
                        ip_stack::IpAddr gw;
                        gw.family = 4;
                        std::memcpy(gw.bytes.data(),
                                    &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, 4);
                        out.gateway = gw;
                    } else if (sa->sa_family == AF_INET6 && sa->sa_len >= sizeof(sockaddr_in6)) {
                        ip_stack::IpAddr gw;
                        gw.family = 6;
                        std::memcpy(gw.bytes.data(),
                                    &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, 16);
                        out.gateway = gw;
                    }
                } else if (bit == RTAX_IFP && sa->sa_family == AF_LINK &&
                           out.interface_name.empty()) {
                    const auto* dl = reinterpret_cast<const sockaddr_dl*>(sa);
                    if (dl->sdl_nlen > 0) {
                        out.interface_name.assign(dl->sdl_data, dl->sdl_nlen);
                    }
                }
                p += darwin_sa_roundup(sa->sa_len);
            }
            found = !out.interface_name.empty();
            break;
        }
        ::close(fd);
        if (!found) {
            if (error.empty()) error = "unable to resolve underlay path via PF_ROUTE";
            return std::nullopt;
        }
        if (out.interface_name == tun_interface) {
            error = "resolved underlay path points back into TUN interface " + tun_interface;
            return std::nullopt;
        }
        return out;
    }

    bool add_route(const OwnedRouteKey& route, RouteKind kind, std::string& error) override {
        (void)kind;
        return modify_route(RTM_ADD, route, error);
    }

    bool delete_route(const OwnedRouteKey& route, std::string& error) override {
        return modify_route(RTM_DELETE, route, error);
    }

private:
    bool modify_route(uint8_t rtm_type, const OwnedRouteKey& route, std::string& error) {
        const ip_stack::IpCidr cidr = canonicalize_cidr(route.prefix);
        if (!cidr.network.valid()) {
            error = "invalid route prefix";
            return false;
        }
        const unsigned int ifindex = ::if_nametoindex(route.interface_name.c_str());
        if (ifindex == 0) {
            error = "unknown interface: " + route.interface_name;
            return false;
        }

        int fd = ::socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
        if (fd < 0) {
            error = std::string("socket(PF_ROUTE) failed: ") + std::strerror(errno);
            return false;
        }

        struct {
            rt_msghdr hdr;
            uint8_t space[512];
        } msg{};

        const bool is_v4 = cidr.network.is_v4();
        const int max_bits = is_v4 ? 32 : 128;
        const bool is_host = (cidr.prefix == max_bits);

        msg.hdr.rtm_version = RTM_VERSION;
        msg.hdr.rtm_type = rtm_type;
        msg.hdr.rtm_flags = RTF_UP | RTF_STATIC | (is_host ? RTF_HOST : 0) |
                            (route.gateway.has_value() ? RTF_GATEWAY : 0);
        msg.hdr.rtm_addrs = RTA_DST | RTA_GATEWAY | (is_host ? 0 : RTA_NETMASK);
        msg.hdr.rtm_index = static_cast<u_short>(ifindex);
        msg.hdr.rtm_pid = ::getpid();
        msg.hdr.rtm_seq = static_cast<int>(++seq_);

        size_t off = 0;
        auto append_sa = [&](const sockaddr* sa) {
            const size_t len = sa->sa_len;
            const size_t aligned = darwin_sa_roundup(len);
            std::memcpy(msg.space + off, sa, len);
            off += aligned;
        };

        // RTA_DST
        if (is_v4) {
            sockaddr_in dst{};
            dst.sin_len = sizeof(dst);
            dst.sin_family = AF_INET;
            std::memcpy(&dst.sin_addr, cidr.network.bytes.data(), 4);
            append_sa(reinterpret_cast<const sockaddr*>(&dst));
        } else {
            sockaddr_in6 dst6{};
            dst6.sin6_len = sizeof(dst6);
            dst6.sin6_family = AF_INET6;
            std::memcpy(&dst6.sin6_addr, cidr.network.bytes.data(), 16);
            append_sa(reinterpret_cast<const sockaddr*>(&dst6));
        }

        // RTA_GATEWAY (IP gateway or AF_LINK interface descriptor)
        if (route.gateway.has_value() && route.gateway->is_v4()) {
            sockaddr_in gw{};
            gw.sin_len = sizeof(gw);
            gw.sin_family = AF_INET;
            std::memcpy(&gw.sin_addr, route.gateway->bytes.data(), 4);
            append_sa(reinterpret_cast<const sockaddr*>(&gw));
        } else if (route.gateway.has_value() && route.gateway->is_v6()) {
            sockaddr_in6 gw6{};
            gw6.sin6_len = sizeof(gw6);
            gw6.sin6_family = AF_INET6;
            std::memcpy(&gw6.sin6_addr, route.gateway->bytes.data(), 16);
            append_sa(reinterpret_cast<const sockaddr*>(&gw6));
        } else {
            sockaddr_dl sdl{};
            sdl.sdl_len = sizeof(sdl);
            sdl.sdl_family = AF_LINK;
            sdl.sdl_index = static_cast<u_short>(ifindex);
            append_sa(reinterpret_cast<const sockaddr*>(&sdl));
        }

        // RTA_NETMASK
        if (!is_host) {
            if (is_v4) {
                sockaddr_in mask{};
                mask.sin_len = sizeof(mask);
                mask.sin_family = AF_INET;
                const uint32_t m =
                    (cidr.prefix <= 0) ? 0u : (0xFFFFFFFFu << (32 - cidr.prefix));
                mask.sin_addr.s_addr = htonl(m);
                append_sa(reinterpret_cast<const sockaddr*>(&mask));
            } else {
                sockaddr_in6 mask6{};
                mask6.sin6_len = sizeof(mask6);
                mask6.sin6_family = AF_INET6;
                const int full = cidr.prefix / 8;
                const int rem = cidr.prefix % 8;
                if (full > 0) {
                    std::memset(&mask6.sin6_addr, 0xFF, static_cast<size_t>(full));
                }
                if (rem > 0) {
                    reinterpret_cast<uint8_t*>(&mask6.sin6_addr)[full] =
                        static_cast<uint8_t>(0xFFu << (8 - rem));
                }
                append_sa(reinterpret_cast<const sockaddr*>(&mask6));
            }
        }

        msg.hdr.rtm_msglen = static_cast<u_short>(sizeof(rt_msghdr) + off);
        const ssize_t n = ::write(fd, &msg, msg.hdr.rtm_msglen);
        const int saved_err = errno;
        ::close(fd);
        if (n < 0) {
            error = std::string("PF_ROUTE write failed: ") + std::strerror(saved_err);
            return false;
        }
        return true;
    }

    uint32_t seq_{0};
};

#endif  // __APPLE__

#ifdef __linux__

class NetlinkRouteBackend final : public RouteBackend {
public:
    NetlinkRouteBackend() = default;

    std::optional<UnderlayPath> resolve_underlay_path(
        const ip_stack::IpAddr& endpoint,
        const std::string& tun_interface,
        std::string& error) override {
        if (!endpoint.valid()) {
            error = "invalid endpoint IP";
            return std::nullopt;
        }
        int nl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (nl < 0) {
            error = std::string("socket(NETLINK_ROUTE) failed: ") + std::strerror(errno);
            return std::nullopt;
        }

        struct {
            nlmsghdr hdr;
            rtmsg rtm;
            uint8_t attrs[128];
        } req{};

        const bool is_v4 = endpoint.is_v4();
        const size_t alen = is_v4 ? 4 : 16;

        req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
        req.hdr.nlmsg_type = RTM_GETROUTE;
        req.hdr.nlmsg_flags = NLM_F_REQUEST;
        req.hdr.nlmsg_seq = ++seq_;
        req.rtm.rtm_family = static_cast<uint8_t>(is_v4 ? AF_INET : AF_INET6);
        req.rtm.rtm_dst_len = static_cast<uint8_t>(is_v4 ? 32 : 128);

        auto* rta = reinterpret_cast<rtattr*>(
            reinterpret_cast<uint8_t*>(&req) + NLMSG_ALIGN(req.hdr.nlmsg_len));
        rta->rta_type = RTA_DST;
        rta->rta_len = static_cast<uint16_t>(RTA_LENGTH(alen));
        std::memcpy(RTA_DATA(rta), endpoint.bytes.data(), alen);
        req.hdr.nlmsg_len = NLMSG_ALIGN(req.hdr.nlmsg_len) + RTA_ALIGN(rta->rta_len);

        if (::send(nl, &req, req.hdr.nlmsg_len, 0) < 0) {
            error = std::string("RTM_GETROUTE send failed: ") + std::strerror(errno);
            ::close(nl);
            return std::nullopt;
        }

        uint8_t buf[1024]{};
        const ssize_t n = ::recv(nl, buf, sizeof(buf), 0);
        ::close(nl);
        if (n < static_cast<ssize_t>(sizeof(nlmsghdr))) {
            error = "RTM_GETROUTE short response";
            return std::nullopt;
        }

        const auto* nh = reinterpret_cast<const nlmsghdr*>(buf);
        if (nh->nlmsg_type == NLMSG_ERROR) {
            error = "RTM_GETROUTE returned NLMSG_ERROR";
            return std::nullopt;
        }
        if (nh->nlmsg_type != RTM_NEWROUTE) {
            error = "unexpected netlink response type";
            return std::nullopt;
        }

        const auto* rtm = static_cast<const rtmsg*>(NLMSG_DATA(nh));
        int attr_len = static_cast<int>(RTM_PAYLOAD(nh));
        UnderlayPath out;
        for (const rtattr* a = RTM_RTA(rtm); RTA_OK(a, attr_len); a = RTA_NEXT(a, attr_len)) {
            if (a->rta_type == RTA_OIF && RTA_PAYLOAD(a) >= sizeof(uint32_t)) {
                uint32_t oif = 0;
                std::memcpy(&oif, RTA_DATA(a), sizeof(uint32_t));
                char ifbuf[IFNAMSIZ]{};
                if (::if_indextoname(oif, ifbuf) != nullptr) {
                    out.interface_name = ifbuf;
                }
            } else if (a->rta_type == RTA_GATEWAY && RTA_PAYLOAD(a) == alen) {
                ip_stack::IpAddr gw;
                gw.family = is_v4 ? 4 : 6;
                std::memcpy(gw.bytes.data(), RTA_DATA(a), alen);
                out.gateway = gw;
            }
        }
        if (out.interface_name.empty()) {
            error = "RTM_GETROUTE returned no output interface";
            return std::nullopt;
        }
        if (out.interface_name == tun_interface) {
            error = "resolved underlay path points into TUN interface " + tun_interface;
            return std::nullopt;
        }
        return out;
    }

    bool add_route(const OwnedRouteKey& route, RouteKind kind, std::string& error) override {
        (void)kind;
        // Never pass NLM_F_REPLACE so pre-existing unrelated RTPROT_BGP routes are preserved.
        return modify_route(RTM_NEWROUTE,
                            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                            route, error);
    }

    bool delete_route(const OwnedRouteKey& route, std::string& error) override {
        return modify_route(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, route, error);
    }

private:
    bool modify_route(uint16_t nlmsg_type, uint16_t nlmsg_flags,
                      const OwnedRouteKey& route, std::string& error) {
        const ip_stack::IpCidr cidr = canonicalize_cidr(route.prefix);
        if (!cidr.network.valid()) {
            error = "invalid route prefix";
            return false;
        }
        const unsigned int oif = ::if_nametoindex(route.interface_name.c_str());
        if (oif == 0) {
            error = "unknown interface: " + route.interface_name;
            return false;
        }

        int nl = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (nl < 0) {
            error = std::string("socket(NETLINK_ROUTE) failed: ") + std::strerror(errno);
            return false;
        }

        struct {
            nlmsghdr hdr;
            rtmsg rtm;
            uint8_t attrs[256];
        } req{};

        const bool is_v4 = cidr.network.is_v4();
        const size_t alen = is_v4 ? 4 : 16;

        req.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
        req.hdr.nlmsg_type = nlmsg_type;
        req.hdr.nlmsg_flags = nlmsg_flags;
        req.hdr.nlmsg_seq = ++seq_;

        req.rtm.rtm_family = static_cast<uint8_t>(is_v4 ? AF_INET : AF_INET6);
        req.rtm.rtm_dst_len = static_cast<uint8_t>(cidr.prefix);
        req.rtm.rtm_table = (route.table <= 255) ? static_cast<uint8_t>(route.table) : RT_TABLE_UNSPEC;
        req.rtm.rtm_protocol = 186;  // RTPROT_BGP
        req.rtm.rtm_scope = route.gateway.has_value() ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
        req.rtm.rtm_type = RTN_UNICAST;

        auto append_attr = [&](uint16_t type, const void* data, size_t len) {
            auto* rta = reinterpret_cast<rtattr*>(
                reinterpret_cast<uint8_t*>(&req) + NLMSG_ALIGN(req.hdr.nlmsg_len));
            rta->rta_type = type;
            rta->rta_len = static_cast<uint16_t>(RTA_LENGTH(len));
            std::memcpy(RTA_DATA(rta), data, len);
            req.hdr.nlmsg_len = NLMSG_ALIGN(req.hdr.nlmsg_len) + RTA_ALIGN(rta->rta_len);
        };

        const uint32_t table_id = route.table;
        append_attr(RTA_TABLE, &table_id, sizeof(table_id));
        if (cidr.prefix > 0) {
            append_attr(RTA_DST, cidr.network.bytes.data(), alen);
        }
        if (route.gateway.has_value() && route.gateway->family == cidr.network.family) {
            append_attr(RTA_GATEWAY, route.gateway->bytes.data(), alen);
        }
        const uint32_t oif_u32 = static_cast<uint32_t>(oif);
        append_attr(RTA_OIF, &oif_u32, sizeof(oif_u32));
        if (route.priority > 0) {
            append_attr(RTA_PRIORITY, &route.priority, sizeof(route.priority));
        }

        if (::send(nl, &req, req.hdr.nlmsg_len, 0) < 0) {
            error = std::string("netlink route send failed: ") + std::strerror(errno);
            ::close(nl);
            return false;
        }

        uint8_t resp[512]{};
        const ssize_t n = ::recv(nl, resp, sizeof(resp), 0);
        ::close(nl);
        if (n < static_cast<ssize_t>(sizeof(nlmsghdr))) {
            error = "netlink route short ack";
            return false;
        }
        const auto* nh = reinterpret_cast<const nlmsghdr*>(resp);
        if (nh->nlmsg_type == NLMSG_ERROR &&
            nh->nlmsg_len >= NLMSG_LENGTH(sizeof(nlmsgerr))) {
            const auto* nlerr = static_cast<const nlmsgerr*>(NLMSG_DATA(nh));
            if (nlerr->error != 0) {
                error = std::string("netlink route error: ") + std::strerror(-nlerr->error);
                return false;
            }
        }
        return true;
    }

    uint32_t seq_{0};
};

#endif  // __linux__

}  // namespace

std::shared_ptr<RouteBackend> create_os_route_backend(std::string& error) {
#ifdef __APPLE__
    (void)error;
    return std::make_shared<PfRouteBackend>();
#elif defined(__linux__)
    (void)error;
    return std::make_shared<NetlinkRouteBackend>();
#else
    error = "OS kernel RouteBackend unsupported on this platform";
    return nullptr;
#endif
}

// --------------------------------------------------------- KernelRouteSync ---

KernelRouteSync::KernelRouteSync(std::shared_ptr<RouteBackend> backend,
                                 std::string tun_interface,
                                 uint32_t table,
                                 uint32_t overlay_priority,
                                 uint32_t underlay_priority)
    : backend_(std::move(backend)),
      tun_interface_(std::move(tun_interface)),
      table_(table),
      overlay_priority_(overlay_priority),
      underlay_priority_(underlay_priority) {}

bool KernelRouteSync::set_protected_endpoints(const std::vector<ip_stack::IpAddr>& endpoints) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopped_) return false;
    std::vector<ip_stack::IpAddr> clean;
    std::set<ip_stack::IpAddr> seen;
    for (const auto& ep : endpoints) {
        if (!ep.valid() || is_unspecified_addr(ep) ||
            is_loopback_addr(ep) || is_multicast_or_broadcast_addr(ep)) {
            continue;
        }
        if (seen.insert(ep).second) {
            clean.push_back(ep);
        }
    }
    protected_endpoints_ = std::move(clean);
    return reconcile_locked(last_desired_);
}

bool KernelRouteSync::reconcile(const std::vector<DesiredOverlayRoute>& desired_routes) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopped_) return false;
    last_desired_ = desired_routes;
    return reconcile_locked(desired_routes);
}

bool KernelRouteSync::reconcile_peer_prefixes(const std::vector<ip_stack::IpCidr>& peer_prefixes) {
    std::vector<DesiredOverlayRoute> desired;
    desired.reserve(peer_prefixes.size());
    for (const auto& p : peer_prefixes) {
        DesiredOverlayRoute d;
        d.prefix = p;
        d.resolves_to_peer = true;
        d.egress_interface = tun_interface_;
        desired.push_back(std::move(d));
    }
    return reconcile(desired);
}

bool KernelRouteSync::ensure_underlay_reserved_locked(const ip_stack::IpAddr& ep,
                                                      std::string& reason) {
    const auto owned_it = owned_underlay_by_ep_.find(ep);
    if (owned_it != owned_underlay_by_ep_.end()) {
        return true;
    }

    if (!backend_) {
        reason = "no RouteBackend attached";
        return false;
    }

    std::optional<UnderlayPath> path;
    const auto cached_it = cached_underlay_paths_.find(ep);
    if (cached_it != cached_underlay_paths_.end()) {
        path = cached_it->second;
    } else {
        std::string resolve_err;
        path = backend_->resolve_underlay_path(ep, tun_interface_, resolve_err);
        if (!path.has_value()) {
            // Fallback: if another protected endpoint of the same address family already
            // resolved a non-TUN default gateway before covering routes were installed,
            // reuse that underlay gateway rather than routing into the TUN.
            for (const auto& [other_ep, other_path] : cached_underlay_paths_) {
                if (other_ep.family == ep.family &&
                    other_path.interface_name != tun_interface_ &&
                    other_path.gateway.has_value()) {
                    path = other_path;
                    break;
                }
            }
        }
        if (!path.has_value()) {
            reason = "cannot resolve independent underlay route for " + ep.to_string() +
                     ": " + resolve_err;
            return false;
        }
    }

    if (path->interface_name.empty() || path->interface_name == tun_interface_) {
        reason = "underlay route for " + ep.to_string() + " points into TUN " + tun_interface_;
        return false;
    }

    cached_underlay_paths_[ep] = *path;

    OwnedRouteKey host_key;
    host_key.table = table_;
    host_key.prefix = ip_stack::IpCidr{ep, ep.is_v4() ? 32 : 128};
    host_key.interface_name = path->interface_name;
    host_key.gateway = path->gateway;
    host_key.priority = underlay_priority_;

    std::string add_err;
    if (!backend_->add_route(host_key, RouteKind::UnderlayBypass, add_err)) {
        reason = "failed to reserve underlay host route for " + ep.to_string() + ": " + add_err;
        return false;
    }
    owned_underlay_by_ep_[ep] = host_key;
    return true;
}

bool KernelRouteSync::reconcile_locked(const std::vector<DesiredOverlayRoute>& desired_routes) {
    failures_.clear();
    if (!backend_ || tun_interface_.empty()) {
        return desired_routes.empty();
    }

    // 1. Reserve independent `/32` and `/128` underlay host routes for all protected endpoints
    //    BEFORE installing any covering overlay routes.
    std::map<ip_stack::IpAddr, std::string> reservation_errors;
    for (const auto& ep : protected_endpoints_) {
        std::string err;
        if (!ensure_underlay_reserved_locked(ep, err)) {
            reservation_errors[ep] = std::move(err);
        }
    }

    // 2. Build the validated set of eligible overlay routes:
    //    - Must resolve to a peer (`resolves_to_peer == true`).
    //    - Never point a host-gateway route into the TUN.
    //    - Every protected endpoint covered by `prefix` must have a strictly more-specific
    //      confirmed non-TUN underlay reservation; otherwise decline `prefix`!
    std::set<OwnedRouteKey> approved_overlay;
    for (const auto& cand : desired_routes) {
        if (!cand.prefix.network.valid()) continue;
        const ip_stack::IpCidr cidr = canonicalize_cidr(cand.prefix);

        if (!cand.resolves_to_peer) {
            if (cand.gateway.has_value() && cand.egress_interface == tun_interface_) {
                failures_.push_back(
                    RouteSyncFailure{cidr, "refusing to point host-gateway route into TUN"});
            }
            continue;
        }

        if (!cand.egress_interface.empty() && cand.egress_interface != tun_interface_) {
            failures_.push_back(
                RouteSyncFailure{cidr, "overlay peer route must target TUN interface"});
            continue;
        }
        if (cand.gateway.has_value()) {
            failures_.push_back(
                RouteSyncFailure{cidr, "refusing host-gateway attribute on TUN overlay route"});
            continue;
        }

        bool endpoint_conflict = false;
        const int host_bits = cidr.network.is_v4() ? 32 : 128;
        for (const auto& ep : protected_endpoints_) {
            if (ep.family != cidr.network.family) continue;
            if (!cidr.contains(ep)) continue;

            // An exact `/32` or `/128` overlay prefix equals the protected endpoint host route
            // itself and would capture or collide with the underlay path.
            if (cidr.prefix >= host_bits) {
                failures_.push_back(RouteSyncFailure{
                    cidr,
                    "declining exact host overlay route matching protected underlay endpoint " +
                        ep.to_string()});
                endpoint_conflict = true;
                break;
            }
            const auto err_it = reservation_errors.find(ep);
            if (err_it != reservation_errors.end() ||
                owned_underlay_by_ep_.find(ep) == owned_underlay_by_ep_.end()) {
                failures_.push_back(RouteSyncFailure{
                    cidr,
                    "declining covering overlay route because underlay endpoint " +
                        ep.to_string() + " could not be reserved outside TUN" +
                        (err_it != reservation_errors.end() ? (": " + err_it->second) : "")});
                endpoint_conflict = true;
                break;
            }
        }
        if (endpoint_conflict) continue;

        OwnedRouteKey key;
        key.table = table_;
        key.prefix = cidr;
        key.interface_name = tun_interface_;
        key.gateway = std::nullopt;
        key.priority = overlay_priority_;
        approved_overlay.insert(std::move(key));
    }

    // 3. Remove owned overlay routes that are no longer in `approved_overlay`
    //    (including previously installed routes now declined after DNS endpoint refresh).
    for (auto it = owned_overlay_.begin(); it != owned_overlay_.end();) {
        if (approved_overlay.find(*it) == approved_overlay.end()) {
            std::string del_err;
            (void)backend_->delete_route(*it, del_err);
            it = owned_overlay_.erase(it);
        } else {
            ++it;
        }
    }

    // 4. Install newly approved overlay routes without overwriting pre-existing routes.
    for (const auto& key : approved_overlay) {
        if (owned_overlay_.find(key) != owned_overlay_.end()) continue;
        std::string add_err;
        if (backend_->add_route(key, RouteKind::OverlayPeer, add_err)) {
            owned_overlay_.insert(key);
        } else {
            failures_.push_back(RouteSyncFailure{key.prefix, add_err});
        }
    }

    // 5. Retire owned underlay reservations for endpoints no longer in `protected_endpoints_`.
    const std::set<ip_stack::IpAddr> active_eps(protected_endpoints_.begin(),
                                                protected_endpoints_.end());
    for (auto it = owned_underlay_by_ep_.begin(); it != owned_underlay_by_ep_.end();) {
        if (active_eps.find(it->first) == active_eps.end()) {
            std::string del_err;
            (void)backend_->delete_route(it->second, del_err);
            cached_underlay_paths_.erase(it->first);
            it = owned_underlay_by_ep_.erase(it);
        } else {
            ++it;
        }
    }

    return failures_.empty();
}

void KernelRouteSync::stop() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopped_) return;
    stopped_ = true;

    if (backend_) {
        // Remove covering overlay routes FIRST so protected endpoints never dip into the TUN.
        for (const auto& key : owned_overlay_) {
            std::string err;
            (void)backend_->delete_route(key, err);
        }
        for (const auto& [ep, key] : owned_underlay_by_ep_) {
            (void)ep;
            std::string err;
            (void)backend_->delete_route(key, err);
        }
    }
    owned_overlay_.clear();
    owned_underlay_by_ep_.clear();
    cached_underlay_paths_.clear();
}

std::set<OwnedRouteKey> KernelRouteSync::owned_overlay_routes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return owned_overlay_;
}

std::set<OwnedRouteKey> KernelRouteSync::owned_underlay_routes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::set<OwnedRouteKey> out;
    for (const auto& [ep, key] : owned_underlay_by_ep_) {
        (void)ep;
        out.insert(key);
    }
    return out;
}

std::vector<RouteSyncFailure> KernelRouteSync::last_failures() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return failures_;
}

}  // namespace kerlico::bgp
