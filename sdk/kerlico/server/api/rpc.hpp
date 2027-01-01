#pragma once

#include "kerlico/server/api.hpp"

#include <cstdint>
#include <vector>

namespace kerlico::management {

enum class GrpcMethod { Unknown, StatsGet, UsersAdd, UsersRemove, StatusGet, ConfigReload };

struct UnaryReply {
    const char* status;
    std::vector<uint8_t> message;
};

// A successful reply includes the gRPC envelope even for an empty body.
// On error the transport sends only headers with the final status.
UnaryReply dispatch_unary(GrpcMethod method, const std::vector<uint8_t>& request,
                          Stats& stats, const UserAddHandler& add, const UserRemoveHandler& remove,
                          const StatusHandler& status = {},
                          const ConfigReloadHandler& reload = {});

}  // namespace kerlico::management
