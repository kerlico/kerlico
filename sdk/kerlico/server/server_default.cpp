// Kept apart from server.cpp so binaries that never use the default registry
// (unit tests) do not need the generated `kerlico-modules` library.
#include "kerlico/server/server.hpp"

namespace kerlico {

Server::Server() : Server(builtin_modules()) {}

}  // namespace kerlico
