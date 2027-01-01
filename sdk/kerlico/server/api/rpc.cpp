#include "rpc.hpp"

#include <cstring>
#include <optional>
#include <string_view>
#include <utility>

namespace kerlico::management {
namespace {

std::optional<std::pair<uint64_t, size_t>> read_varint(const uint8_t* buf, size_t len,
                                                       size_t offset) {
    uint64_t val = 0;
    unsigned shift = 0;
    size_t pos = offset;
    while (pos < len && shift < 64) {
        uint8_t b = buf[pos++];
        if (shift == 63 && b > 1) return std::nullopt;
        val |= uint64_t(b & 0x7F) << shift;
        if ((b & 0x80) == 0) return std::make_pair(val, pos);
        shift += 7;
    }
    return std::nullopt;
}

void push_varint(std::vector<uint8_t>& out, uint64_t v) {
    do {
        uint8_t b = static_cast<uint8_t>(v & 0x7F);
        v >>= 7;
        if (v != 0) b |= 0x80;
        out.push_back(b);
    } while (v != 0);
}

void push_proto_bytes(std::vector<uint8_t>& out, uint32_t field, const uint8_t* data, size_t len) {
    push_varint(out, (uint64_t(field) << 3) | 2);
    push_varint(out, len);
    out.insert(out.end(), data, data + len);
}

void push_proto_varint(std::vector<uint8_t>& out, uint32_t field, uint64_t val) {
    push_varint(out, (uint64_t(field) << 3) | 0);
    push_varint(out, val);
}

std::optional<std::pair<const uint8_t*, size_t>> unwrap_grpc_message(
    const std::vector<uint8_t>& raw) {
    if (raw.size() < 5 || raw[0] != 0) return std::nullopt;
    uint32_t mlen = (uint32_t(raw[1]) << 24) | (uint32_t(raw[2]) << 16) |
                    (uint32_t(raw[3]) << 8) | uint32_t(raw[4]);
    if (size_t(mlen) != raw.size() - 5) return std::nullopt;
    return std::make_pair(raw.data() + 5, size_t(mlen));
}

std::vector<uint8_t> wrap_grpc_message(const std::vector<uint8_t>& msg) {
    std::vector<uint8_t> out(5 + msg.size());
    out[0] = 0;
    uint32_t mlen = static_cast<uint32_t>(msg.size());
    out[1] = static_cast<uint8_t>((mlen >> 24) & 0xFF);
    out[2] = static_cast<uint8_t>((mlen >> 16) & 0xFF);
    out[3] = static_cast<uint8_t>((mlen >> 8) & 0xFF);
    out[4] = static_cast<uint8_t>(mlen & 0xFF);
    if (!msg.empty()) std::memcpy(out.data() + 5, msg.data(), msg.size());
    return out;
}

struct Field {
    uint64_t number;
    std::string_view text;
};

// Both the unary schema and each settings entry contain only length-delimited
// fields. Views refer to the request buffer until dispatch returns.
std::optional<Field> next_field(const uint8_t* data, size_t len, size_t& pos) {
    const auto tag = read_varint(data, len, pos);
    if (!tag || (tag->first & 7) != 2) return std::nullopt;
    const auto size = read_varint(data, len, tag->second);
    if (!size || size->first > len - size->second) return std::nullopt;
    const auto length = static_cast<size_t>(size->first);
    const auto* start = reinterpret_cast<const char*>(data + size->second);
    pos = size->second + length;
    return Field{tag->first >> 3, std::string_view(start, length)};
}

bool parse_kv_entry(std::string_view entry, Settings& out) {
    std::string key, value;
    size_t pos = 0;
    const auto* bytes = reinterpret_cast<const uint8_t*>(entry.data());
    while (pos < entry.size()) {
        const auto field = next_field(bytes, entry.size(), pos);
        if (!field) return false;
        if (field->number == 1) key = field->text;
        else if (field->number == 2) value = field->text;
        else return false;
    }
    if (key.empty()) return false;
    out[key] = std::move(value);
    return true;
}

struct Request {
    std::string tag_or_counter;
    std::string email;
    Settings settings;
};

std::optional<Request> parse_request(GrpcMethod method, const std::vector<uint8_t>& request) {
    const auto message = unwrap_grpc_message(request);
    if (!message) return std::nullopt;
    const auto [buf, len] = *message;
    Request result;
    size_t pos = 0;
    while (pos < len) {
        const auto field = next_field(buf, len, pos);
        if (!field) return std::nullopt;
        if (field->number == 1) {
            result.tag_or_counter = field->text;
        } else if (field->number == 2 &&
                   (method == GrpcMethod::UsersAdd || method == GrpcMethod::UsersRemove ||
                    method == GrpcMethod::ConfigReload)) {
            result.email = field->text;
        } else if (field->number == 3 && method == GrpcMethod::UsersAdd) {
            if (!parse_kv_entry(field->text, result.settings)) return std::nullopt;
        } else {
            return std::nullopt;
        }
    }
    if ((method == GrpcMethod::UsersAdd || method == GrpcMethod::UsersRemove) &&
        (result.tag_or_counter.empty() || result.email.empty())) {
        return std::nullopt;
    }
    return result;
}

}  // namespace

UnaryReply dispatch_unary(GrpcMethod method, const std::vector<uint8_t>& request,
                          Stats& stats, const UserAddHandler& add, const UserRemoveHandler& remove,
                          const StatusHandler& status, const ConfigReloadHandler& reload) {
    if (method == GrpcMethod::Unknown) return {"12", {}};
    const auto parsed = parse_request(method, request);
    if (!parsed) return {"3", {}};
    const auto& name = parsed->tag_or_counter;
    std::vector<uint8_t> reply;
    if (method == GrpcMethod::StatsGet) {
        push_proto_bytes(reply, 1, reinterpret_cast<const uint8_t*>(name.data()), name.size());
        push_proto_varint(reply, 2, stats.get(name));
    } else if (method == GrpcMethod::StatusGet) {
        if (!status) return {"12", {}};
        try {
            std::string json_text = status(name);
            push_proto_bytes(reply, 1, reinterpret_cast<const uint8_t*>(json_text.data()),
                             json_text.size());
        } catch (...) {
            return {"13", {}};
        }
    } else if (method == GrpcMethod::ConfigReload) {
        if (!reload) return {"12", {}};
        try {
            ReloadOutcome out = reload(parsed->tag_or_counter, parsed->email);
            push_proto_varint(reply, 1, out.ok ? 1u : 0u);
            push_proto_varint(reply, 2, out.requires_restart ? 1u : 0u);
            if (!out.error.empty()) {
                push_proto_bytes(reply, 3, reinterpret_cast<const uint8_t*>(out.error.data()),
                                 out.error.size());
            }
            if (!out.summary_json.empty()) {
                push_proto_bytes(reply, 4,
                                 reinterpret_cast<const uint8_t*>(out.summary_json.data()),
                                 out.summary_json.size());
            }
        } catch (...) {
            return {"13", {}};
        }
    } else {
        try {
            const bool accepted = method == GrpcMethod::UsersAdd
                ? add && add(name, parsed->email, parsed->settings)
                : remove && remove(name, parsed->email);
            if (!accepted) return {"5", {}};
        } catch (...) {
            // Handler errors belong to this RPC. Exception text can include user settings.
            return {"13", {}};
        }
    }
    return {"0", wrap_grpc_message(reply)};
}

}  // namespace kerlico::management
