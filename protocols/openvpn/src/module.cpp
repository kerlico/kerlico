// OpenVPN module entry point: `openvpn + tcp` inbound (TLS-Crypt / AEAD data
// channel, built-in user-space IP stack). OpenVPN has no landing role.

#include "kerlico/module/module.hpp"
#include "openvpn.hpp"

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    const json& s = spec.settings;
    OpenVpnServerConfig cfg;
    cfg.ca_pem = pem_or_file(str(s, "ca", "caCertificate"));
    cfg.cert_pem = pem_or_file(str(s, "certificate", "certificateFile"));
    cfg.key_pem = pem_or_file(str(s, "privateKey", "keyFile"));
    std::string subnet = str(s, "subnet", "subnetV4");
    if (!subnet.empty()) cfg.subnet_v4 = std::move(subnet);
    cfg.mtu = u16(s, "mtu", 1400);
    if (cfg.ca_pem.empty() || cfg.cert_pem.empty() || cfg.key_pem.empty()) {
        error = "ca, certificate and privateKey are required";
        return nullptr;
    }
    auto inbound = std::make_unique<OpenVpnInbound>(spec.tag, outbound, stats);
    for (const auto& account : spec.accounts) {
        std::string cn = str(account.fields, "commonName", "cn");
        if (cn.empty()) cn = account.email;
        if (!inbound->add_user({account.email, cn})) {
            error = "invalid user";
            return nullptr;
        }
    }
    if (!inbound->listen(spec.listen, spec.port, cfg)) {
        error = "listen failed";
        return nullptr;
    }
    OpenVpnInbound* ptr = inbound.get();
    UserOps ops;
    ops.add = [ptr](const std::string& email, const Settings& us) {
        std::string cn = setting(us, "commonName", "cn");
        if (cn.empty()) cn = email;
        return ptr->add_user({email, cn});
    };
    ops.remove = [ptr](const std::string& email) { return ptr->remove_user(email); };
    return std::make_unique<OwnedInboundNode<OpenVpnInbound>>(std::move(inbound), std::move(ops));
}

}  // namespace

const ProtocolModule& openvpn() {
    static const ProtocolModule module{"openvpn", {"openvpn"}, make_inbound, {}};
    return module;
}

}  // namespace kerlico::modules
