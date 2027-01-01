#include "kerlico/dns/dns.hpp"
#include "kerlico/dns/wire.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <fstream>
#include <netdb.h>
#include <netinet/in.h>
#include <nlohmann/json.hpp>
#include <random>
#include <sstream>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

namespace kerlico {

using json = nlohmann::json;

namespace {

using dns_wire::is_already_normalized_host;
using dns_wire::is_valid_rfc1035_domain;
using dns_wire::kMaxHostLength;

constexpr size_t kMaxDnsCacheEntries = 4096;
constexpr size_t kMaxCachedAddressesPerEntry = 16;
constexpr uint32_t kFakeDnsTtl = 5;

uint16_t random_txid() {
    uint16_t id = 0;
    if (::getentropy(&id, sizeof(id)) == 0) {
        return id;
    }
    thread_local std::random_device rd;
    return static_cast<uint16_t>(rd());
}

// O(1) prefix filter for FakeDNS ranges (198.18.0.0/15, fc00::/18, and
// IPv4-mapped ::ffff:198.18.0.0/111) so ordinary domain names and public IPs
// reject in a few byte comparisons without invoking inet_pton.
bool might_be_fake_ip(std::string_view s) noexcept {
    const size_t n = s.size();
    if (n >= 10 && n <= 15 &&
        s[0] == '1' && s[1] == '9' && s[2] == '8' && s[3] == '.' &&
        s[4] == '1' && (s[5] == '8' || s[5] == '9') && s[6] == '.') {
        return true;
    }
    if (n >= 6 && n <= 45 &&
        (s[0] == 'f' || s[0] == 'F' || s[0] == ':' || s[0] == '0')) {
        const size_t scan = std::min<size_t>(n, 5);
        for (size_t i = 0; i < scan; ++i) {
            if (s[i] == ':') return true;
        }
    }
    return false;
}

bool parse_fake_pool_ip(const std::string& ip_literal, bool& is_v4,
                        std::string* canonical_out) noexcept {
    if (!might_be_fake_ip(ip_literal) || ip_literal.find('\0') != std::string::npos) return false;
    char buf[INET6_ADDRSTRLEN]{};
    if (ip_literal[0] == '1') {
        in_addr a4{};
        if (::inet_pton(AF_INET, ip_literal.c_str(), &a4) != 1) return false;
        if ((ntohl(a4.s_addr) & 0xFFFE0000u) != 0xC6120000u) return false;
        is_v4 = true;
        if (canonical_out != nullptr) {
            if (::inet_ntop(AF_INET, &a4, buf, sizeof(buf)) == nullptr) return false;
            canonical_out->assign(buf);
        }
        return true;
    }
    in6_addr a6{};
    if (::inet_pton(AF_INET6, ip_literal.c_str(), &a6) != 1) return false;
    if (a6.s6_addr[0] == 0xFC && a6.s6_addr[1] == 0x00 && (a6.s6_addr[2] & 0xC0) == 0x00) {
        is_v4 = false;
        if (canonical_out != nullptr) {
            if (::inet_ntop(AF_INET6, &a6, buf, sizeof(buf)) == nullptr) return false;
            canonical_out->assign(buf);
        }
        return true;
    }
    bool v4_mapped = (a6.s6_addr[10] == 0xFF && a6.s6_addr[11] == 0xFF);
    for (int i = 0; i < 10 && v4_mapped; ++i) {
        v4_mapped = (a6.s6_addr[i] == 0);
    }
    if (v4_mapped && a6.s6_addr[12] == 198 && (a6.s6_addr[13] & 0xFE) == 18) {
        is_v4 = true;
        if (canonical_out != nullptr) {
            in_addr a4{};
            std::memcpy(&a4, a6.s6_addr + 12, 4);
            if (::inet_ntop(AF_INET, &a4, buf, sizeof(buf)) == nullptr) return false;
            canonical_out->assign(buf);
        }
        return true;
    }
    return false;
}

inline char qtype_cache_tag(uint16_t qtype) noexcept {
    return qtype == dns_wire::kTypeA ? '\x01' : '\x1c';
}

std::optional<std::vector<std::string>> lookup_etc_hosts(const std::string& norm_host) {
    struct EtcHostsTable {
        std::mutex mu;
        dev_t dev{0};
        ino_t ino{0};
        off_t size{-1};
        time_t mtime{0};
        long mtime_nsec{0};
        std::unordered_map<std::string, std::vector<std::string>> map;
    };
    static EtcHostsTable table;

    struct stat st{};
    if (::stat("/etc/hosts", &st) != 0 || !S_ISREG(st.st_mode)) {
        return std::nullopt;
    }
#if defined(__APPLE__)
    const long mtime_ns = st.st_mtimespec.tv_nsec;
#elif defined(__linux__)
    const long mtime_ns = st.st_mtim.tv_nsec;
#else
    const long mtime_ns = 0;
#endif

    std::lock_guard<std::mutex> lock(table.mu);
    if (table.size != st.st_size || table.mtime != st.st_mtime ||
        table.mtime_nsec != mtime_ns || table.ino != st.st_ino || table.dev != st.st_dev) {
        std::unordered_map<std::string, std::vector<std::string>> refreshed;
        std::ifstream in("/etc/hosts");
        std::string line;
        while (std::getline(in, line)) {
            const size_t hash = line.find('#');
            if (hash != std::string::npos) line.resize(hash);
            std::istringstream iss(line);
            std::string ip;
            if (!(iss >> ip)) continue;
            if (dns_wire::ip_literal_family(ip) == 0) continue;
            std::string alias;
            while (iss >> alias) {
                std::string key = dns_wire::normalize_host(alias);
                if (key.empty()) continue;
                auto& vec = refreshed[key];
                if (std::find(vec.begin(), vec.end(), ip) == vec.end()) {
                    vec.push_back(ip);
                }
            }
        }
        table.map = std::move(refreshed);
        table.dev = st.st_dev;
        table.ino = st.st_ino;
        table.size = st.st_size;
        table.mtime = st.st_mtime;
        table.mtime_nsec = mtime_ns;
    }

    auto it = table.map.find(norm_host);
    if (it == table.map.end()) return std::nullopt;
    return it->second;
}

bool valid_outbound_spec(const std::string& text) {
    if (parse_outbound(text).has_value()) return true;
    if (text.rfind("landing:", 0) == 0 && text.size() > 8) return true;
    return false;
}

std::vector<DnsUpstream> load_system_nameservers() {
    std::vector<DnsUpstream> out;
    std::ifstream in("/etc/resolv.conf");
    std::string line;
    while (std::getline(in, line)) {
        size_t pos = line.find_first_not_of(" \t");
        if (pos == std::string::npos || line[pos] == '#' || line[pos] == ';') continue;
        if (line.compare(pos, 10, "nameserver") != 0) continue;
        pos += 10;
        if (pos >= line.size() || (line[pos] != ' ' && line[pos] != '\t')) continue;
        size_t ip_start = line.find_first_not_of(" \t", pos);
        if (ip_start == std::string::npos) continue;
        size_t ip_end = line.find_first_of(" \t\r\n#;", ip_start);
        std::string ip = line.substr(ip_start, ip_end == std::string::npos ? std::string::npos
                                                                           : ip_end - ip_start);
        if (dns_wire::ip_literal_family(ip) != 0) {
            DnsUpstream u;
            u.address = std::move(ip);
            u.port = 53;
            u.transport = Transport::Udp;
            u.outbound = "default";
            out.push_back(std::move(u));
        }
    }
    return out;
}

}  // namespace

// ------------------------------------------------------------- DnsConfig ---

std::optional<DnsConfig> DnsConfig::parse(const std::string& json_text, std::string& error) {
    json root = json::parse(json_text, nullptr, false, true);
    if (root.is_discarded() || !root.is_object()) {
        error = "dns is not a JSON object";
        return std::nullopt;
    }
    DnsConfig config;

    if (root.contains("queryStrategy")) {
        if (!root["queryStrategy"].is_string()) {
            error = "bad dns queryStrategy";
            return std::nullopt;
        }
        std::string s = root["queryStrategy"].get<std::string>();
        if (s == "UseIP") {
            config.strategy = QueryStrategy::UseIP;
        } else if (s == "UseIPv4") {
            config.strategy = QueryStrategy::UseIPv4;
        } else if (s == "UseIPv6") {
            config.strategy = QueryStrategy::UseIPv6;
        } else {
            error = "bad dns queryStrategy " + s;
            return std::nullopt;
        }
    }

    if (root.contains("fakedns")) {
        if (!root["fakedns"].is_boolean()) {
            error = "bad dns fakedns";
            return std::nullopt;
        }
        config.fakedns = root["fakedns"].get<bool>();
    }

    if (root.contains("hosts")) {
        if (!root["hosts"].is_object()) {
            error = "bad dns hosts";
            return std::nullopt;
        }
        for (auto it = root["hosts"].begin(); it != root["hosts"].end(); ++it) {
            std::vector<std::string> addresses;
            if (it.value().is_string()) {
                addresses.push_back(it.value().get<std::string>());
            } else if (it.value().is_array()) {
                for (const auto& address : it.value()) {
                    if (!address.is_string()) {
                        error = "bad host entry " + it.key();
                        return std::nullopt;
                    }
                    addresses.push_back(address.get<std::string>());
                }
            } else {
                error = "bad host entry " + it.key();
                return std::nullopt;
            }
            if (addresses.empty()) {
                error = "empty host entry " + it.key();
                return std::nullopt;
            }
            for (const auto& address : addresses) {
                if (dns_wire::ip_literal_family(address) == 0) {
                    error = "bad host address " + address;
                    return std::nullopt;
                }
            }
            std::string key = dns_wire::normalize_host(it.key());
            if (key.empty()) {
                error = "empty host key";
                return std::nullopt;
            }
            config.hosts[key] = std::move(addresses);
        }
    }

    if (root.contains("servers")) {
        if (!root["servers"].is_array()) {
            error = "bad dns servers";
            return std::nullopt;
        }
        for (const auto& item : root["servers"]) {
            if (!item.is_object()) {
                error = "bad dns server entry";
                return std::nullopt;
            }
            DnsUpstream upstream;
            if (!item.contains("address") || !item["address"].is_string()) {
                error = "bad dns server address";
                return std::nullopt;
            }
            upstream.address = item["address"].get<std::string>();
            if (item.contains("port")) {
                uint64_t p = 0;
                if (item["port"].is_number_unsigned()) {
                    p = item["port"].get<uint64_t>();
                } else if (item["port"].is_number_integer()) {
                    int64_t sp = item["port"].get<int64_t>();
                    if (sp > 0) p = static_cast<uint64_t>(sp);
                }
                if (p == 0 || p > 65535) {
                    error = "bad dns server port";
                    return std::nullopt;
                }
                upstream.port = static_cast<uint16_t>(p);
            }
            if (item.contains("transport")) {
                if (!item["transport"].is_string()) {
                    error = "bad dns server transport";
                    return std::nullopt;
                }
                std::string tr = item["transport"].get<std::string>();
                if (tr == "udp") {
                    upstream.transport = Transport::Udp;
                } else if (tr == "tcp") {
                    upstream.transport = Transport::Tcp;
                } else {
                    error = "bad dns server transport " + tr;
                    return std::nullopt;
                }
            }
            if (item.contains("outbound")) {
                if (!item["outbound"].is_string()) {
                    error = "bad dns outbound";
                    return std::nullopt;
                }
                upstream.outbound = item["outbound"].get<std::string>();
            }
            if (upstream.address.empty() || dns_wire::ip_literal_family(upstream.address) == 0) {
                error = "bad dns server " + upstream.address;
                return std::nullopt;
            }
            if (!valid_outbound_spec(upstream.outbound)) {
                error = "bad dns outbound " + upstream.outbound;
                return std::nullopt;
            }
            config.servers.push_back(std::move(upstream));
        }
    }

    if (root.contains("listen")) {
        if (!root["listen"].is_string()) {
            error = "bad dns listen";
            return std::nullopt;
        }
        std::string listen_addr = root["listen"].get<std::string>();
        if (dns_wire::ip_literal_family(listen_addr) == 0) {
            error = "bad dns listen address";
            return std::nullopt;
        }
        uint16_t port = 53;
        if (root.contains("port")) {
            uint64_t p = 0;
            if (root["port"].is_number_unsigned()) {
                p = root["port"].get<uint64_t>();
            } else if (root["port"].is_number_integer()) {
                int64_t sp = root["port"].get<int64_t>();
                if (sp > 0) p = static_cast<uint64_t>(sp);
            }
            if (p == 0 || p > 65535) {
                error = "bad dns listen";
                return std::nullopt;
            }
            port = static_cast<uint16_t>(p);
        }
        config.listen = std::move(listen_addr);
        config.listen_port = port;
    }

    return config;
}

std::vector<std::string> DnsConfig::lookup(const std::string& host) const {
    DnsResolver resolver(*this);
    return resolver.lookup(host);
}

// ----------------------------------------------------------- FakeDnsPool ---

FakeDnsPool::FakeDnsPool(uint32_t max_entries)
    : max_entries_(std::max<uint32_t>(1, std::min<uint32_t>(max_entries, 131070u))) {}

bool FakeDnsPool::is_in_fake_pool(const std::string& ip_literal) {
    bool is_v4 = false;
    return parse_fake_pool_ip(ip_literal, is_v4, nullptr);
}

std::string FakeDnsPool::allocate_v4(const std::string& domain) {
    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(domain);
    if (!already_norm) norm_buf = dns_wire::normalize_host(domain);
    const std::string& norm = already_norm ? domain : norm_buf;

    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = v4_pool_.by_domain.find(norm); it != v4_pool_.by_domain.end()) {
        v4_pool_.lru.splice(v4_pool_.lru.begin(), v4_pool_.lru, it->second);
        return it->second->ip;
    }

    if (v4_pool_.lru.size() < max_entries_) {
        constexpr uint32_t kBase = 0xC6120000u;
        uint32_t offset = v4_pool_.next_offset++;
        uint32_t raw = htonl(kBase + offset);
        char buf[INET_ADDRSTRLEN]{};
        ::inet_ntop(AF_INET, &raw, buf, sizeof(buf));
        std::string ip(buf);
        v4_pool_.lru.push_front(Entry{norm, ip});
        auto node_it = v4_pool_.lru.begin();
        v4_pool_.by_domain[node_it->domain] = node_it;
        v4_pool_.by_ip[node_it->ip] = node_it;
        return ip;
    }

    // Pool full: LRU eviction — reuse the least recently used entry's FakeIP.
    auto victim = std::prev(v4_pool_.lru.end());
    v4_pool_.by_domain.erase(victim->domain);
    victim->domain = norm;
    v4_pool_.lru.splice(v4_pool_.lru.begin(), v4_pool_.lru, victim);
    v4_pool_.by_domain[victim->domain] = victim;
    return victim->ip;
}

std::string FakeDnsPool::allocate_v6(const std::string& domain) {
    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(domain);
    if (!already_norm) norm_buf = dns_wire::normalize_host(domain);
    const std::string& norm = already_norm ? domain : norm_buf;

    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = v6_pool_.by_domain.find(norm); it != v6_pool_.by_domain.end()) {
        v6_pool_.lru.splice(v6_pool_.lru.begin(), v6_pool_.lru, it->second);
        return it->second->ip;
    }

    if (v6_pool_.lru.size() < max_entries_) {
        uint32_t offset = v6_pool_.next_offset++;
        in6_addr addr{};
        addr.s6_addr[0] = 0xFC;
        addr.s6_addr[1] = 0x00;
        addr.s6_addr[12] = static_cast<uint8_t>((offset >> 24) & 0xFF);
        addr.s6_addr[13] = static_cast<uint8_t>((offset >> 16) & 0xFF);
        addr.s6_addr[14] = static_cast<uint8_t>((offset >> 8) & 0xFF);
        addr.s6_addr[15] = static_cast<uint8_t>(offset & 0xFF);
        char buf[INET6_ADDRSTRLEN]{};
        ::inet_ntop(AF_INET6, &addr, buf, sizeof(buf));
        std::string ip(buf);
        v6_pool_.lru.push_front(Entry{norm, ip});
        auto node_it = v6_pool_.lru.begin();
        v6_pool_.by_domain[node_it->domain] = node_it;
        v6_pool_.by_ip[node_it->ip] = node_it;
        return ip;
    }

    // Pool full: LRU eviction — reuse the least recently used entry's FakeIP.
    auto victim = std::prev(v6_pool_.lru.end());
    v6_pool_.by_domain.erase(victim->domain);
    victim->domain = norm;
    v6_pool_.lru.splice(v6_pool_.lru.begin(), v6_pool_.lru, victim);
    v6_pool_.by_domain[victim->domain] = victim;
    return victim->ip;
}

std::optional<std::string> FakeDnsPool::restore(const std::string& ip_literal) const {
    bool is_v4 = false;
    std::string canonical;
    if (!parse_fake_pool_ip(ip_literal, is_v4, &canonical)) return std::nullopt;

    std::lock_guard<std::mutex> lock(mutex_);
    FamilyPool& pool = is_v4 ? v4_pool_ : v6_pool_;
    auto it = pool.by_ip.find(canonical);
    if (it == pool.by_ip.end()) return std::nullopt;
    // Touch LRU on lookup so active connections' FakeIPs are preserved.
    pool.lru.splice(pool.lru.begin(), pool.lru, it->second);
    return it->second->domain;
}

// ----------------------------------------------------------- DnsResolver ---

DnsResolver::DnsResolver(DnsConfig config) : config_(std::move(config)) {}

void DnsResolver::set_exchange_fn(DnsExchangeFn fn) {
    std::lock_guard<std::mutex> lock(hook_mutex_);
    exchange_fn_ = std::move(fn);
}

std::optional<std::string> DnsResolver::restore_fake_ip(const std::string& host_or_ip) const {
    if (!config_.fakedns || !might_be_fake_ip(host_or_ip)) return std::nullopt;
    return fake_pool_.restore(host_or_ip);
}

size_t DnsResolver::prune_expired() const {
    const auto now = std::chrono::steady_clock::now();
    size_t removed = 0;
    std::lock_guard<std::mutex> lock(cache_mutex_);
    for (auto it = cache_.begin(); it != cache_.end();) {
        if (it->second.expires_at <= now) {
            it = cache_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

void DnsResolver::invalidate(const std::string& host) const {
    std::string norm = dns_wire::normalize_host(host);
    std::lock_guard<std::mutex> lock(cache_mutex_);
    // Bump generation under cache_mutex_ even on an empty cache so in-flight
    // upstream queries started prior to invalidate() cannot write stale TTLs.
    generation_.fetch_add(1, std::memory_order_acq_rel);
    if (norm.empty() || norm.size() > kMaxHostLength) return;
    char key[kMaxHostLength + 1];
    std::memcpy(key, norm.data(), norm.size());
    std::string_view cache_key(key, norm.size() + 1);

    key[norm.size()] = qtype_cache_tag(dns_wire::kTypeA);
    if (auto it = cache_.find(cache_key); it != cache_.end()) {
        cache_.erase(it);
    }
    key[norm.size()] = qtype_cache_tag(dns_wire::kTypeAAAA);
    if (auto it = cache_.find(cache_key); it != cache_.end()) {
        cache_.erase(it);
    }
}

std::optional<std::vector<uint8_t>> DnsResolver::exchange_once(
    const DnsUpstream& upstream, Transport transport, const std::vector<uint8_t>& packet) const {
    DnsExchangeFn hook;
    {
        std::lock_guard<std::mutex> lock(hook_mutex_);
        hook = exchange_fn_;
    }
    if (hook) {
        return hook(upstream, transport, packet.data(), packet.size());
    }
    if (upstream.outbound != "default" && upstream.outbound != "native-v4" &&
        upstream.outbound != "native-v6") {
        // Non-native upstream without an Outbound hook cannot dial directly.
        return std::nullopt;
    }
    int fam = dns_wire::ip_literal_family(upstream.address);
    if (upstream.outbound == "native-v4" && fam != 4) return std::nullopt;
    if (upstream.outbound == "native-v6" && fam != 6) return std::nullopt;
    return dns_wire::native_exchange(upstream.address, upstream.port, transport, packet.data(),
                                     packet.size());
}

std::optional<DnsParsedAnswer> DnsResolver::query_type(const std::string& norm_host,
                                                       uint16_t qtype) const {
    if (norm_host.size() > kMaxHostLength) return std::nullopt;
    char key[kMaxHostLength + 1];
    std::memcpy(key, norm_host.data(), norm_host.size());
    key[norm_host.size()] = qtype_cache_tag(qtype);
    std::string_view cache_key(key, norm_host.size() + 1);

    uint64_t gen_before = 0;
    {
        const auto check_now = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(cache_mutex_);
        gen_before = generation_.load(std::memory_order_acquire);
        auto it = cache_.find(cache_key);
        if (it != cache_.end()) {
            if (it->second.expires_at > check_now) {
                DnsParsedAnswer cached;
                cached.addresses = it->second.addresses;
                cached.rcode = it->second.rcode;
                // A downstream cache must not keep an answer past our expiry.
                cached.min_ttl = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(
                        it->second.expires_at - check_now).count());
                return cached;
            }
            cache_.erase(it);
        }
    }

    const std::vector<DnsUpstream>* upstreams = &config_.servers;
    if (upstreams->empty()) {
        static const std::vector<DnsUpstream> kSystemServers = load_system_nameservers();
        upstreams = &kSystemServers;
    }

    for (const auto& upstream : *upstreams) {
        uint16_t id = random_txid();
        auto pkt = dns_wire::build_query(id, norm_host, qtype, /*edns=*/true);
        if (!pkt.has_value()) return std::nullopt;

        auto raw = exchange_once(upstream, upstream.transport, *pkt);
        std::optional<DnsParsedAnswer> parsed;
        if (raw.has_value()) {
            parsed = dns_wire::parse_response(raw->data(), raw->size(), id, norm_host, qtype);
        }
        if (parsed.has_value() && parsed->truncated && upstream.transport == Transport::Udp) {
            uint16_t tcp_id = random_txid();
            auto tcp_pkt = dns_wire::build_query(tcp_id, norm_host, qtype, /*edns=*/true);
            if (tcp_pkt.has_value()) {
                auto tcp_raw = exchange_once(upstream, Transport::Tcp, *tcp_pkt);
                if (tcp_raw.has_value()) {
                    parsed = dns_wire::parse_response(tcp_raw->data(), tcp_raw->size(), tcp_id,
                                                      norm_host, qtype);
                } else {
                    parsed.reset();
                }
            }
        }
        if (!parsed.has_value() || parsed->truncated) {
            continue;
        }
        if (parsed->rcode == 0 || parsed->rcode == 3) {
            const auto post_io_now = std::chrono::steady_clock::now();
            std::lock_guard<std::mutex> lock(cache_mutex_);
            if (generation_.load(std::memory_order_acquire) == gen_before) {
                if (cache_.size() >= kMaxDnsCacheEntries) {
                    for (auto it = cache_.begin(); it != cache_.end();) {
                        if (it->second.expires_at <= post_io_now) {
                            it = cache_.erase(it);
                        } else {
                            ++it;
                        }
                    }
                    if (cache_.size() >= kMaxDnsCacheEntries) {
                        size_t to_evict = kMaxDnsCacheEntries / 4;
                        for (auto it = cache_.begin(); it != cache_.end() && to_evict > 0;
                             --to_evict) {
                            it = cache_.erase(it);
                        }
                    }
                }
                uint32_t ttl = parsed->addresses.empty() ? 10 : parsed->min_ttl;
                CacheEntry entry;
                if (parsed->addresses.size() <= kMaxCachedAddressesPerEntry) {
                    entry.addresses = parsed->addresses;
                } else {
                    entry.addresses.assign(
                        parsed->addresses.begin(),
                        parsed->addresses.begin() +
                            static_cast<std::ptrdiff_t>(kMaxCachedAddressesPerEntry));
                }
                entry.rcode = parsed->rcode;
                entry.expires_at = post_io_now + std::chrono::seconds(ttl);
                cache_[std::string(cache_key)] = std::move(entry);
            }
            return parsed;
        }
    }

    return std::nullopt;
}

ResolvedAddresses DnsResolver::resolve(const std::string& host,
                                       std::optional<QueryStrategy> strategy_override) const {
    ResolvedAddresses result;
    QueryStrategy strat = strategy_override.value_or(config_.strategy);

    const std::string* target_host = &host;
    std::optional<std::string> restored_host;
    if (config_.fakedns && FakeDnsPool::is_in_fake_pool(host)) {
        restored_host = fake_pool_.restore(host);
        if (!restored_host.has_value()) {
            // Reject unmapped or LRU-evicted FakeIPs instead of letting them
            // fall through as routable literal IP targets.
            return result;
        }
        target_host = &*restored_host;
        if (FakeDnsPool::is_in_fake_pool(*target_host)) {
            return result;
        }
    }

    int literal_fam = dns_wire::ip_literal_family(*target_host);
    if (literal_fam == 4) {
        if (strat != QueryStrategy::UseIPv6) result.v4.push_back(*target_host);
        return result;
    }
    if (literal_fam == 6) {
        if (strat != QueryStrategy::UseIPv4) result.v6.push_back(*target_host);
        return result;
    }

    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(*target_host);
    if (!already_norm) {
        norm_buf = dns_wire::normalize_host(*target_host);
    }
    const std::string& norm = already_norm ? *target_host : norm_buf;
    if (norm.empty()) return result;

    if (!config_.hosts.empty()) {
        if (auto it = config_.hosts.find(norm); it != config_.hosts.end()) {
            for (const auto& ip : it->second) {
                int fam = dns_wire::ip_literal_family(ip);
                if (fam == 4 && strat != QueryStrategy::UseIPv6) result.v4.push_back(ip);
                if (fam == 6 && strat != QueryStrategy::UseIPv4) result.v6.push_back(ip);
            }
            return result;
        }
    }

    if (norm == "localhost") {
        if (strat != QueryStrategy::UseIPv6) result.v4.push_back("127.0.0.1");
        if (strat != QueryStrategy::UseIPv4) result.v6.push_back("::1");
        return result;
    }

    if (auto etc_ips = lookup_etc_hosts(norm); etc_ips.has_value()) {
        for (const auto& ip : *etc_ips) {
            int fam = dns_wire::ip_literal_family(ip);
            if (fam == 4 && strat != QueryStrategy::UseIPv6) result.v4.push_back(ip);
            if (fam == 6 && strat != QueryStrategy::UseIPv4) result.v6.push_back(ip);
        }
        if (!result.empty()) return result;
    }

    const bool want_v4 = (strat != QueryStrategy::UseIPv6);
    const bool want_v6 = (strat != QueryStrategy::UseIPv4);
    bool hit_v4 = !want_v4;
    bool hit_v6 = !want_v6;
    bool got_noerror_wire_response = false;

    // Combined single-lock cache probe for A and/or AAAA using one reusable key buffer.
    if (norm.size() <= kMaxHostLength) {
        char key[kMaxHostLength + 1];
        std::memcpy(key, norm.data(), norm.size());
        std::string_view cache_key(key, norm.size() + 1);

        const auto now = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(cache_mutex_);
        if (want_v4) {
            key[norm.size()] = qtype_cache_tag(dns_wire::kTypeA);
            auto it = cache_.find(cache_key);
            if (it != cache_.end()) {
                if (it->second.expires_at > now) {
                    result.v4 = it->second.addresses;
                    hit_v4 = true;
                    if (it->second.rcode == 0) got_noerror_wire_response = true;
                } else {
                    cache_.erase(it);
                }
            }
        }
        if (want_v6) {
            key[norm.size()] = qtype_cache_tag(dns_wire::kTypeAAAA);
            auto it = cache_.find(cache_key);
            if (it != cache_.end()) {
                if (it->second.expires_at > now) {
                    result.v6 = it->second.addresses;
                    hit_v6 = true;
                    if (it->second.rcode == 0) got_noerror_wire_response = true;
                } else {
                    cache_.erase(it);
                }
            }
        }
    }

    if (!hit_v4) {
        if (auto ans = query_type(norm, dns_wire::kTypeA)) {
            if (ans->rcode == 0) got_noerror_wire_response = true;
            result.v4 = std::move(ans->addresses);
        }
    }
    if (!hit_v6) {
        if (auto ans = query_type(norm, dns_wire::kTypeAAAA)) {
            if (ans->rcode == 0) got_noerror_wire_response = true;
            result.v6 = std::move(ans->addresses);
        }
    }

    // Fallback to OS resolver only when no explicit upstream servers were
    // configured and wire queries either failed or returned NXDOMAIN (so local
    // /etc/hosts or NSS names still resolve even when system DNS replies NXDOMAIN).
    if (!got_noerror_wire_response && result.empty() && config_.servers.empty() &&
        is_valid_rfc1035_domain(norm)) {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(norm.c_str(), nullptr, &hints, &res) == 0 && res != nullptr) {
            for (addrinfo* item = res; item != nullptr; item = item->ai_next) {
                char text[INET6_ADDRSTRLEN]{};
                if (item->ai_family == AF_INET && want_v4) {
                    ::inet_ntop(AF_INET,
                                &reinterpret_cast<sockaddr_in*>(item->ai_addr)->sin_addr, text,
                                sizeof(text));
                    if (std::find(result.v4.begin(), result.v4.end(), text) == result.v4.end()) {
                        result.v4.emplace_back(text);
                    }
                } else if (item->ai_family == AF_INET6 && want_v6) {
                    ::inet_ntop(AF_INET6,
                                &reinterpret_cast<sockaddr_in6*>(item->ai_addr)->sin6_addr, text,
                                sizeof(text));
                    if (std::find(result.v6.begin(), result.v6.end(), text) == result.v6.end()) {
                        result.v6.emplace_back(text);
                    }
                }
            }
            ::freeaddrinfo(res);
        }
    }

    return result;
}

std::vector<std::string> DnsResolver::lookup(const std::string& host) const {
    return resolve(host).all();
}

DnsResolver::ListenerAnswer DnsResolver::resolve_for_listener(const std::string& qname,
                                                              uint16_t qtype) const {
    ListenerAnswer out;
    if (qtype != dns_wire::kTypeA && qtype != dns_wire::kTypeAAAA) {
        return out;
    }

    std::string norm_buf;
    const bool already_norm = is_already_normalized_host(qname);
    if (!already_norm) norm_buf = dns_wire::normalize_host(qname);
    const std::string& norm = already_norm ? qname : norm_buf;
    if (norm.empty()) return out;

    // Static hosts take precedence even with FakeDNS enabled.
    if (!config_.hosts.empty()) {
        if (auto it = config_.hosts.find(norm); it != config_.hosts.end()) {
            const int want_fam = (qtype == dns_wire::kTypeA) ? 4 : 6;
            for (const auto& ip : it->second) {
                if (dns_wire::ip_literal_family(ip) == want_fam) {
                    out.addresses.push_back(ip);
                }
            }
            out.rcode = 0;
            return out;
        }
    }

    if (norm == "localhost") {
        out.addresses.push_back(qtype == dns_wire::kTypeA ? "127.0.0.1" : "::1");
        out.rcode = 0;
        out.ttl = 60;
        return out;
    }

    if (!is_valid_rfc1035_domain(norm)) {
        out.rcode = 3;
        return out;
    }

    if (config_.fakedns) {
        if (dns_wire::ip_literal_family(norm) != 0) {
            out.rcode = 3;
            return out;
        }
        if (qtype == dns_wire::kTypeA) {
            out.addresses.push_back(fake_pool_.allocate_v4(norm));
        } else {
            out.addresses.push_back(fake_pool_.allocate_v6(norm));
        }
        out.rcode = 0;
        out.ttl = kFakeDnsTtl;
        return out;
    }

    if (auto etc_ips = lookup_etc_hosts(norm); etc_ips.has_value()) {
        const int want_fam = (qtype == dns_wire::kTypeA) ? 4 : 6;
        for (const auto& ip : *etc_ips) {
            if (dns_wire::ip_literal_family(ip) == want_fam) {
                out.addresses.push_back(ip);
            }
        }
        out.rcode = 0;
        out.ttl = 60;
        return out;
    }

    bool upstream_nxdomain = false;
    if (auto ans = query_type(norm, qtype)) {
        if (ans->rcode != 3 || !config_.servers.empty()) {
            out.addresses = std::move(ans->addresses);
            out.rcode = ans->rcode;
            out.ttl = ans->min_ttl;
            return out;
        }
        upstream_nxdomain = true;
    }

    // An explicit upstream disables local NSS fallback, even for NXDOMAIN.
    if (config_.servers.empty()) {
        addrinfo hints{};
        hints.ai_family = (qtype == dns_wire::kTypeA) ? AF_INET : AF_INET6;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        int rc = ::getaddrinfo(norm.c_str(), nullptr, &hints, &res);
        if (rc == 0 && res != nullptr) {
            for (addrinfo* item = res; item != nullptr; item = item->ai_next) {
                char text[INET6_ADDRSTRLEN]{};
                if (item->ai_family == AF_INET && qtype == dns_wire::kTypeA) {
                    ::inet_ntop(AF_INET,
                                &reinterpret_cast<sockaddr_in*>(item->ai_addr)->sin_addr, text,
                                sizeof(text));
                    if (std::find(out.addresses.begin(), out.addresses.end(), text) ==
                        out.addresses.end()) {
                        out.addresses.emplace_back(text);
                    }
                } else if (item->ai_family == AF_INET6 && qtype == dns_wire::kTypeAAAA) {
                    ::inet_ntop(AF_INET6,
                                &reinterpret_cast<sockaddr_in6*>(item->ai_addr)->sin6_addr, text,
                                sizeof(text));
                    if (std::find(out.addresses.begin(), out.addresses.end(), text) ==
                        out.addresses.end()) {
                        out.addresses.emplace_back(text);
                    }
                }
            }
            ::freeaddrinfo(res);
            out.rcode = 0;
            out.ttl = 60;
            return out;
        }
        if (upstream_nxdomain || rc == EAI_NONAME
#ifdef EAI_NODATA
            || rc == EAI_NODATA
#endif
        ) {
            out.rcode = 3;  // NXDOMAIN
            return out;
        }
    }

    // All upstreams failed: return SERVFAIL (RCODE = 2).
    out.rcode = 2;
    return out;
}

}  // namespace kerlico
