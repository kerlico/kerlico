#include "kerlico/server/server.hpp"

#include <cassert>

using namespace kerlico;

int main() {
    unsigned calls = 0;
    ProtocolModule inbound{};
    inbound.name = "probe";
    inbound.aliases = {"probe", "alias"};
    inbound.make_inbound = [&](const InboundSpec&, Outbound&, Stats&, std::string&) {
        ++calls;
        return std::unique_ptr<InboundNode>{};
    };
    ProtocolModule landing{};
    landing.name = "remote";
    landing.aliases = {"remote"};
    landing.make_landing = [&](const LandingSpec&, std::string&) {
        ++calls;
        return LandFn{};
    };
    ModuleRegistry modules;
    modules.add(inbound);
    modules.add(landing);
    std::string error;
    auto config = [](const std::string& node, const std::string& endpoint) {
        return R"({"inbounds":[{"tag":"n","port":1234,"listen":"127.0.0.1","protocol":")" +
               node + R"("}],"landings":{"ep":{"protocol":")" + endpoint +
               R"(","address":"example.invalid","port":1234,"settings":{"password":"sentinel"}}}})";
    };
    assert(Server::check_config(config("alias", "remote"), modules, error));
    assert(error.empty() && calls == 0);
    Server server(modules);
    for (const auto& text : {config("unknown", "remote"), config("alias", "unknown"),
                             config("alias", "probe"), config("remote", "remote")}) {
        assert(ServerConfig::parse(text, error));
        assert(!Server::check_config(text, modules, error));
        assert(!error.empty() && error.find("sentinel") == std::string::npos);
        const auto diagnostic = error;
        assert(!server.run(text, error));
        assert(error == diagnostic && calls == 0);
    }
    assert(!Server::check_config(R"({"inbounds":[{"port":"sentinel"}]})", modules, error));
    assert(!error.empty() && error.find("sentinel") == std::string::npos && calls == 0);
}
