#include "kerlico/module/module.hpp"

#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace kerlico {

void ModuleRegistry::add(const ProtocolModule& module) {
    modules_.push_back(&module);
    for (const auto& alias : module.aliases) by_alias_[alias] = &module;
}

const ProtocolModule* ModuleRegistry::find(const std::string& alias) const {
    auto it = by_alias_.find(alias);
    return it == by_alias_.end() ? nullptr : it->second;
}

std::vector<std::string> ModuleRegistry::names() const {
    std::vector<std::string> out;
    out.reserve(modules_.size());
    for (const auto* m : modules_) {
        if (m->name != nullptr) out.emplace_back(m->name);
    }
    return out;
}

namespace modjson {

std::string str(const json& obj, const char* key, const char* alt) {
    if (!obj.is_object()) return {};
    if (key != nullptr) {
        if (auto it = obj.find(key); it != obj.end() && it->is_string()) {
            return it->get<std::string>();
        }
    }
    if (alt != nullptr) {
        if (auto it = obj.find(alt); it != obj.end() && it->is_string()) {
            return it->get<std::string>();
        }
    }
    return {};
}

bool has_str(const json& obj, const char* key) {
    if (!obj.is_object() || key == nullptr) return false;
    auto it = obj.find(key);
    return it != obj.end() && it->is_string();
}

bool boolean(const json& obj, const char* key, bool fallback) {
    if (!obj.is_object() || key == nullptr) return fallback;
    auto it = obj.find(key);
    if (it == obj.end()) return fallback;
    if (it->is_boolean()) return it->get<bool>();
    if (it->is_string()) {
        std::string v = it->get<std::string>();
        if (v == "true" || v == "1") return true;
        if (v == "false" || v == "0") return false;
    }
    return fallback;
}

uint16_t u16(const json& obj, const char* key, uint16_t fallback) {
    if (!obj.is_object() || key == nullptr) return fallback;
    auto it = obj.find(key);
    if (it == obj.end()) return fallback;
    if (it->is_number_unsigned()) {
        uint64_t v = it->get<uint64_t>();
        return (v <= 65535) ? static_cast<uint16_t>(v) : fallback;
    }
    if (it->is_number_integer()) {
        int64_t v = it->get<int64_t>();
        return (v >= 0 && v <= 65535) ? static_cast<uint16_t>(v) : fallback;
    }
    if (it->is_string()) {
        const std::string s = it->get<std::string>();
        if (s.empty() || s.size() > 5) return fallback;
        uint32_t v = 0;
        for (unsigned char c : s) {
            if (c < '0' || c > '9') return fallback;
            v = v * 10u + static_cast<uint32_t>(c - '0');
        }
        if (v <= 65535u) return static_cast<uint16_t>(v);
    }
    return fallback;
}

std::vector<std::string> split_list(const std::string& text) {
    std::vector<std::string> out;
    std::string current;
    auto flush = [&]() {
        size_t a = current.find_first_not_of(" \t");
        size_t b = current.find_last_not_of(" \t");
        if (a != std::string::npos) out.push_back(current.substr(a, b - a + 1));
        current.clear();
    };
    for (char c : text) {
        if (c == ',') {
            flush();
        } else {
            current.push_back(c);
        }
    }
    flush();
    return out;
}

std::vector<std::string> str_list(const json& obj, const char* key, const char* alt) {
    std::vector<std::string> out;
    if (!obj.is_object()) return out;
    auto it = (key != nullptr) ? obj.find(key) : obj.end();
    if (it == obj.end() && alt != nullptr) it = obj.find(alt);
    if (it == obj.end()) return out;
    if (it->is_string()) return split_list(it->get<std::string>());
    if (it->is_array()) {
        for (const auto& item : *it) {
            if (item.is_string()) out.push_back(item.get<std::string>());
        }
    }
    return out;
}

bool split_host_port(const std::string& target, std::string& host, uint16_t& port) {
    if (target.empty() || target.find('\0') != std::string::npos) return false;
    std::string_view sv(target);
    std::string_view host_part;
    std::string_view port_part;
    if (sv.front() == '[') {
        const size_t rb = sv.find(']');
        if (rb == std::string_view::npos || rb + 2 > sv.size() || sv[rb + 1] != ':') {
            return false;
        }
        host_part = sv.substr(1, rb - 1);
        port_part = sv.substr(rb + 2);
    } else {
        const size_t first_colon = sv.find(':');
        if (first_colon == std::string_view::npos) return false;
        // Reject unbracketed IPv6 literals without a port (more than one ':').
        if (sv.rfind(':') != first_colon) return false;
        host_part = sv.substr(0, first_colon);
        port_part = sv.substr(first_colon + 1);
    }
    if (host_part.empty()) return false;
    for (unsigned char c : host_part) {
        if (c <= 0x20 || c == 0x7F || c == '[' || c == ']') return false;
    }
    if (port_part.empty() || port_part.size() > 5) return false;
    uint32_t parsed_port = 0;
    for (unsigned char c : port_part) {
        if (c < '0' || c > '9') return false;
        parsed_port = parsed_port * 10u + static_cast<uint32_t>(c - '0');
    }
    if (parsed_port == 0 || parsed_port > 65535u) return false;
    host.assign(host_part.data(), host_part.size());
    port = static_cast<uint16_t>(parsed_port);
    return true;
}

std::string strip_cidr_prefix(const std::string& ip_or_cidr) {
    auto slash = ip_or_cidr.find('/');
    return (slash == std::string::npos) ? ip_or_cidr : ip_or_cidr.substr(0, slash);
}

std::string pem_or_file(const std::string& text) {
    if (text.empty()) return {};
    if (std::string_view(text).starts_with("-----BEGIN ")) return text;
    if (text.find('\0') != std::string::npos) {
        throw std::runtime_error("PEM file cannot be opened");
    }

    constexpr off_t kMaxPemFileBytes = 16 * 1024 * 1024;
    int open_flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    const int fd = ::open(text.c_str(), open_flags);
    if (fd < 0) {
        throw std::runtime_error("PEM file cannot be opened");
    }
    struct FdGuard {
        int fd;
        ~FdGuard() { ::close(fd); }
    } guard{fd};

    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > kMaxPemFileBytes) {
        throw std::runtime_error("PEM file is empty or not a regular file");
    }

    std::string out;
    out.reserve(static_cast<size_t>(st.st_size));
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (out.size() + static_cast<size_t>(n) > static_cast<size_t>(kMaxPemFileBytes)) {
                throw std::runtime_error("PEM file exceeds maximum allowed size");
            }
            out.append(buf, static_cast<size_t>(n));
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        throw std::runtime_error("failed to read PEM file");
    }
    if (out.empty()) {
        throw std::runtime_error("PEM file is empty");
    }
    return out;
}

std::string setting(const Settings& s, const char* key, const char* alt_key) {
    if (key != nullptr) {
        if (auto it = s.find(key); it != s.end()) return it->second;
    }
    if (alt_key != nullptr) {
        if (auto it = s.find(alt_key); it != s.end()) return it->second;
    }
    return {};
}

Transport transport(const json& settings) {
    std::string t = str(settings, "transport", "network");
    return (t == "udp" || t == "UDP") ? Transport::Udp : Transport::Tcp;
}

}  // namespace modjson

}  // namespace kerlico
