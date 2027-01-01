#include "kerlico/server/keygen.hpp"

#include <nlohmann/json.hpp>
#include <openssl/base64.h>
#include <openssl/curve25519.h>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>

namespace kerlico {
namespace {

using json = nlohmann::json;

std::string lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string encode_b64(const uint8_t* data, size_t len) {
    size_t out_len = 0;
    if (EVP_EncodedLength(&out_len, len) == 0 || out_len == 0) return {};
    std::string out(out_len, '\0');
    const size_t n = EVP_EncodeBlock(reinterpret_cast<uint8_t*>(out.data()), data, len);
    out.resize(n);
    return out;
}

std::string encode_b64url_nopad(const uint8_t* data, size_t len) {
    std::string s = encode_b64(data, len);
    for (char& c : s) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!s.empty() && s.back() == '=') s.pop_back();
    return s;
}

std::string encode_hex(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0Fu]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

}  // namespace

bool generate_key_material_json(const std::string& kind_in, std::string& out_json,
                                std::string& error) {
    error.clear();
    out_json.clear();
    const std::string kind = lower_ascii(kind_in);

    if (kind == "nitrogen" || kind == "wireguard" || kind == "wg") {
        uint8_t pub[32]{};
        uint8_t priv[32]{};
        uint8_t psk[32]{};
        X25519_keypair(pub, priv);
        if (RAND_bytes(psk, sizeof(psk)) != 1) {
            OPENSSL_cleanse(priv, sizeof(priv));
            OPENSSL_cleanse(psk, sizeof(psk));
            error = "random generation failed";
            return false;
        }
        json j = {
            {"type", kind == "nitrogen" ? "nitrogen" : "wireguard"},
            {"privateKey", encode_b64(priv, sizeof(priv))},
            {"publicKey", encode_b64(pub, sizeof(pub))},
            {"psk", encode_b64(psk, sizeof(psk))},
        };
        if (kind == "nitrogen") {
            uint8_t lid[16]{};
            if (RAND_bytes(lid, sizeof(lid)) != 1) {
                OPENSSL_cleanse(priv, sizeof(priv));
                OPENSSL_cleanse(psk, sizeof(psk));
                error = "random generation failed";
                return false;
            }
            j["linkId"] = encode_hex(lid, sizeof(lid));
        }
        OPENSSL_cleanse(priv, sizeof(priv));
        OPENSSL_cleanse(psk, sizeof(psk));
        out_json = j.dump();
        return true;
    }

    if (kind == "p2p") {
        uint8_t secret[32]{};
        if (RAND_bytes(secret, sizeof(secret)) != 1) {
            error = "random generation failed";
            return false;
        }
        json j = {
            {"type", "p2p"},
            {"secret", encode_b64(secret, sizeof(secret))},
        };
        OPENSSL_cleanse(secret, sizeof(secret));
        out_json = j.dump();
        return true;
    }

    if (kind == "reality") {
        uint8_t pub[32]{};
        uint8_t priv[32]{};
        uint8_t sid[8]{};
        X25519_keypair(pub, priv);
        if (RAND_bytes(sid, sizeof(sid)) != 1) {
            OPENSSL_cleanse(priv, sizeof(priv));
            error = "random generation failed";
            return false;
        }
        json j = {
            {"type", "reality"},
            {"privateKey", encode_b64url_nopad(priv, sizeof(priv))},
            {"publicKey", encode_b64url_nopad(pub, sizeof(pub))},
            {"shortId", encode_hex(sid, sizeof(sid))},
        };
        OPENSSL_cleanse(priv, sizeof(priv));
        out_json = j.dump();
        return true;
    }

    if (kind == "ss2022" || kind == "ss2022-256" || kind == "ss2022-128") {
        const size_t key_len = (kind == "ss2022-128") ? 16u : 32u;
        uint8_t key[32]{};
        if (RAND_bytes(key, key_len) != 1) {
            error = "random generation failed";
            return false;
        }
        json j = {
            {"type", key_len == 16u ? "ss2022-128" : "ss2022-256"},
            {"key", encode_b64(key, key_len)},
        };
        OPENSSL_cleanse(key, sizeof(key));
        out_json = j.dump();
        return true;
    }

    if (kind == "api-token" || kind == "token") {
        uint8_t tok[32]{};
        if (RAND_bytes(tok, sizeof(tok)) != 1) {
            error = "random generation failed";
            return false;
        }
        json j = {
            {"type", "api-token"},
            {"token", encode_b64url_nopad(tok, sizeof(tok))},
        };
        OPENSSL_cleanse(tok, sizeof(tok));
        out_json = j.dump();
        return true;
    }

    error = "unsupported keygen type (expected: nitrogen, p2p, wireguard, reality, ss2022, ss2022-128, ss2022-256, api-token)";
    return false;
}

}  // namespace kerlico
