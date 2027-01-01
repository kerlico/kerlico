#pragma once

#include <string>

namespace kerlico {

/// Generate compliant key material for the requested kind
/// (`nitrogen`, `p2p`, `wireguard`, `reality`, `ss2022`, `ss2022-128`, `ss2022-256`)
/// and return a JSON object string. Returns false with `error` for unknown kinds.
bool generate_key_material_json(const std::string& kind, std::string& out_json,
                                std::string& error);

}  // namespace kerlico
