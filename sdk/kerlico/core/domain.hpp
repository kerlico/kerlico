#pragma once

/// Shared settings, destinations and exit choices. Inbounds transfer flows to
/// Outbound, which owns dialing. See docs/architecture.md.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace kerlico {

enum class Transport { Tcp, Udp };

enum class Exit { NativeV4, NativeV6, WarpV4, WarpV6, Landing };

enum class OutboundChoice { Default, NativeV4, NativeV6, WarpV4, WarpV6, Landing };

inline const char* exit_tag(Exit exit) {
    switch (exit) {
        case Exit::NativeV4: return "native-v4";
        case Exit::NativeV6: return "native-v6";
        case Exit::WarpV4: return "warp-v4";
        case Exit::WarpV6: return "warp-v6";
        case Exit::Landing: return "landing";
    }
    return "";
}

/// Parse a rule or node exit. The server resolves landing:<name> to a policy
/// or endpoint after parsing.
std::optional<OutboundChoice> parse_outbound(const std::string& text);

struct OpenError : std::runtime_error {
    enum class Kind { Again, Settings, Transport };
    Kind kind;
    explicit OpenError(Kind k) : std::runtime_error("open error"), kind(k) {}
};

using Settings = std::map<std::string, std::string>;

/// A resolved or unresolved target handed from an inbound to the outbound.
struct Destination {
    std::string host;
    uint16_t port{};
    Transport transport{Transport::Tcp};

    Destination() = default;
    Destination(std::string host, uint16_t port, Transport transport)
        : host(std::move(host)), port(port), transport(transport) {}
};

}  // namespace kerlico
