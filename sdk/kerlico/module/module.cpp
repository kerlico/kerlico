#include "kerlico/module/module.hpp"

#include <fstream>
#include <sstream>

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
    for (const auto* m : modules_) out.emplace_back(m->name);
    return out;
}

namespace modjson {

std::string str(const json& obj, const char* key, const char* alt) {
    if (!obj.is_object()) return {};
    if (auto it = obj.find(key); it != obj.end() && it->is_string()) {
        return it->get<std::string>();
    }
    if (alt != nullptr) {
        if (auto it = obj.find(alt); it != obj.end() && it->is_string()) {
            return it->get<std::string>();
        }
    }
    return {};
}

bool has_str(const json& obj, const char* key) {
    if (!obj.is_object()) return false;
    auto it = obj.find(key);
    return it != obj.end() && it->is_string();
}

bool boolean(const json& obj, const char* key, bool fallback) {
    if (!obj.is_object()) return fallback;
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
    if (!obj.is_object()) return fallback;
    auto it = obj.find(key);
    if (it == obj.end()) return fallback;
    if (it->is_number_unsigned()) {
        uint64_t v = it->get<uint64_t>();
        return (v <= 65535) ? static_cast<uint16_t>(v) : fallback;
    }
    if (it->is_string()) {
        try {
            int v = std::stoi(it->get<std::string>());
            if (v >= 0 && v <= 65535) return static_cast<uint16_t>(v);
        } catch (...) {
        }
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
    auto it = obj.find(key);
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
    if (target.empty()) return false;
    std::string port_text;
    if (target.front() == '[') {
        auto rb = target.find(']');
        if (rb == std::string::npos || rb + 2 > target.size() || target[rb + 1] != ':') {
            return false;
        }
        host = target.substr(1, rb - 1);
        port_text = target.substr(rb + 2);
    } else {
        auto colon = target.rfind(':');
        if (colon == std::string::npos) return false;
        host = target.substr(0, colon);
        port_text = target.substr(colon + 1);
    }
    try {
        int p = std::stoi(port_text);
        if (p <= 0 || p > 65535) return false;
        port = static_cast<uint16_t>(p);
        return !host.empty();
    } catch (...) {
        return false;
    }
}

std::string strip_cidr_prefix(const std::string& ip_or_cidr) {
    auto slash = ip_or_cidr.find('/');
    return (slash == std::string::npos) ? ip_or_cidr : ip_or_cidr.substr(0, slash);
}

std::string pem_or_file(const std::string& text) {
    if (text.empty() || text.find("-----BEGIN") != std::string::npos) return text;
    std::ifstream in(text, std::ios::binary);
    if (!in) return text;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string setting(const Settings& s, const char* key, const char* alt_key) {
    if (auto it = s.find(key); it != s.end()) return it->second;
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
