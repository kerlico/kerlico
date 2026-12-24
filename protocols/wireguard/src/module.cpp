// WireGuard module entry point: Noise_IKpsk2 inbound with the built-in
// user-space IP stack (`wg` / `wireguard`) and landing. See docs/architecture.md.

#include "kerlico/module/module.hpp"
#include "wg.hpp"

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    std::string priv = str(spec.settings, "privateKey", "secretKey");
    uint16_t mtu = u16(spec.settings, "mtu", 1420);
    if (priv.empty()) {
        error = "privateKey is required";
        return nullptr;
    }
    auto inbound = std::make_unique<WgInbound>(spec.tag, outbound, stats);
    for (const auto& account : spec.accounts) {
        WgPeerAccount peer;
        peer.email = account.email;
        peer.public_key = str(account.fields, "publicKey");
        peer.preshared_key = str(account.fields, "presharedKey", "psk");
        peer.allowed_ips = str_list(account.fields, "allowedIPs", "allowedIps");
        if (!inbound->add_user(peer)) {
            error = "invalid peer";
            return nullptr;
        }
    }
    if (!inbound->listen(spec.listen, spec.port, priv, mtu)) {
        error = "listen failed";
        return nullptr;
    }
    WgInbound* ptr = inbound.get();
    UserOps ops;
    ops.add = [ptr](const std::string& email, const Settings& us) {
        WgPeerAccount peer;
        peer.email = email;
        peer.public_key = setting(us, "publicKey");
        peer.preshared_key = setting(us, "presharedKey", "psk");
        peer.allowed_ips = split_list(setting(us, "allowedIPs", "allowedIps"));
        return ptr->add_user(peer);
    };
    ops.remove = [ptr](const std::string& email) { return ptr->remove_user(email); };
    return std::make_unique<OwnedInboundNode<WgInbound>>(std::move(inbound), std::move(ops));
}

LandFn make_landing(const LandingSpec& spec, std::string& error) {
    const json& s = spec.settings;
    WgLandingConfig cfg;
    cfg.address = spec.address;
    cfg.port = spec.port;
    cfg.private_key = str(s, "privateKey", "secretKey");
    cfg.peer_public_key = str(s, "publicKey", "peerPublicKey");
    cfg.preshared_key = str(s, "presharedKey", "psk");
    std::string v4 = strip_cidr_prefix(str(s, "localAddress", "localIpv4"));
    if (!v4.empty()) cfg.local_ipv4 = std::move(v4);
    cfg.local_ipv6 = strip_cidr_prefix(str(s, "localIpv6"));
    cfg.mtu = u16(s, "mtu", 1420);
    if (s.contains("reserved") && s["reserved"].is_array() && s["reserved"].size() == 3) {
        for (size_t i = 0; i < 3; ++i) {
            if (s["reserved"][i].is_number_unsigned()) {
                cfg.reserved[i] = static_cast<uint8_t>(s["reserved"][i].get<unsigned>());
            }
        }
    }
    cfg.dns = spec.dns;
    if (cfg.private_key.empty() || cfg.peer_public_key.empty()) {
        error = "privateKey and publicKey are required";
        return {};
    }
    return make_wg_landing(std::move(cfg));
}

}  // namespace

const ProtocolModule& wireguard() {
    static const ProtocolModule module{
        "wireguard", {"wg", "wireguard"}, make_inbound, make_landing};
    return module;
}

}  // namespace kerlico::modules
