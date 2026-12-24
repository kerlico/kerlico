# OpenVPN Design

- Repository: `kerlico/openvpn` (module `openvpn`, config alias `openvpn`)
- Role: server inbound only — **no landing role**
- Interoperability: OpenVPN 2.x official sources (`src/openvpn/ssl_pkt.{h,c}`, `reliable.h`, `ssl.c`, `crypto.c`) and official OpenVPN 2.x clients
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound**: `openvpn + tcp` — OpenVPN 2.x over a TCP carrier, with mutual TLS (X.509 Common Name as the user identity), `key_method 2` key derivation including the RFC 5705 `EXPORTER-OpenVPN-datakeys` tls-ekm variant and the classic `openvpn_PRF` (TLS 1.0 `P_MD5^P_SHA1`) variant, AES-256-GCM and CHACHA20-POLY1305 data channels, and the built-in user-space IPv4/IPv6 stack terminating inner traffic.
**Not supported**: UDP carrier, `tls-auth`/`tls-crypt` control-channel wrapping, `key_method 1`, `--secret` static key mode, and any landing dialer (OpenVPN has no landing role here).

## 2. Interoperability

The references are OpenVPN's own sources. `tests/openvpn.cpp` checks the packet-layer layouts against `ssl_pkt.c`; `tests/inbound.cpp` runs a full OpenVPN 2.x TCP client built on BoringSSL — mutual TLS over `P_CONTROL_V1`, `P_CONTROL_HARD_RESET_CLIENT_V2/SERVER_V2`, `PUSH_REQUEST`/`PUSH_REPLY`, and `P_DATA_V2` — through `Outbound`.

## 3. Architecture

```mermaid
flowchart TB
    CLI["official OpenVPN 2.x client"]
    subgraph IN["src/inbound.cpp · OpenVpnInbound"]
        CTL["control channel: mutual TLS over<br/>P_CONTROL_V1 reliable ACK"]
        KEY["key_method 2 key derivation<br/>(tls-ekm or openvpn_PRF)"]
        DATA["P_DATA_V2 AEAD data channel"]
    end
    CORE["src/openvpn.cpp<br/>packet layer + crypto"]
    STACK["user-space IP stack<br/>sdk/kerlico/ip_stack<br/>(aliased by src/ip_stack.hpp)"]
    OUT["kerlico-outbound (SDK)"]
    CLI --> CTL --> CORE
    CTL --> KEY --> DATA
    DATA --> STACK
    STACK -- "Handoff per inner flow" --> OUT
```

| File | Role |
|---|---|
| `src/openvpn.cpp/.hpp` | packet layer: opcode / key-id packing, reliable ACK block, session ids, HARD_RESET bodies, TCP framing, key derivation, data-channel AEAD (`kerlico::openvpn`) |
| `src/inbound.cpp` | `OpenVpnInbound`: TCP listener, control channel, user (CN) table, inner-packet dispatch |
| `src/ip_stack.hpp` | alias of the SDK's `kerlico/ip_stack` (`kerlico::openvpn::stack`) |
| `src/module.cpp` | `kerlico::modules::openvpn()`: JSON → inbound (no landing) |

## 4. Wire format

Packet: the first byte is `opcode(5 bits) | key_id(3 bits)`; then (without `tls-auth`/`tls-crypt`) `sender_sid(8) ack_len(1) [ack ids...] [remote_sid(8)] [msg_id(4) payload...]`. `P_ACK_V1` carries only `sender_sid(8) ack_len(1) [ids] [remote_sid]`. Data: `P_DATA_V2` is `[opcode|key_id(1) | peer_id(3 BE) | pkt_id(4 BE)]` (8-byte AAD) `|| AEAD_TAG(16) || AEAD_CIPHERTEXT`. On TCP every packet is prefixed with a 16-bit big-endian length.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as OpenVPN 2.x client
    participant I as OpenVpnInbound
    participant O as Outbound
    participant T as inner target
    C->>I: P_CONTROL_HARD_RESET_CLIENT_V2
    I-->>C: P_CONTROL_HARD_RESET_SERVER_V2
    C->>I: mutual TLS over P_CONTROL_V1 (client cert)
    I->>I: verify CA chain + Common Name against users
    alt CN registered
        C->>I: PUSH_REQUEST
        I-->>C: PUSH_REPLY
        C->>I: P_DATA_V2 (inner IP packets)
        I->>O: Handoff(tag, user, inner target)
        O->>T: dial
        T-->>C: replies as P_DATA_V2
    else CN not registered or untrusted CA
        I-->>C: TLS failure
    end
```

```mermaid
stateDiagram-v2
    [*] --> HardReset
    HardReset --> ControlTLS : reset accepted
    ControlTLS --> Data : CN ok + keys derived
    ControlTLS --> Closed : bad CA / unregistered CN
    Data --> Data : inner TCP / UDP / ICMP flows
    Data --> Revoked : remove_user
    Revoked --> [*]
```

## 6. Data plane

`P_DATA_V2` packets are decrypted in place and fed to the shared user-space IPv4/IPv6 stack; each inner TCP / UDP flow becomes an ordinary `Handoff` on the SDK data plane. The reliable-ACK control channel runs on the same TCP carrier with bounded retransmission state.

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `ca` | string | required | `caCertificate` | inline PEM or file path |
| `certificate` | string | required | `certificateFile` | inline PEM or file path |
| `privateKey` | string | required | `keyFile` | inline PEM or file path |
| `subnet` | string | `"10.8.0.0/24"` | `subnetV4` | inner IPv4 subnet; server `.1`, clients `.2…` |
| `mtu` | number | `1400` | | |

Per-user fields: `email`, `commonName` (alias `cn`; defaults to `email`).

Landing: none — `make_landing` is empty for this module.

## 8. Security notes

- The client certificate is verified against `ca` and its Common Name must match a registered user; valid-CA-but-unregistered CN and untrusted-CA clients both fail the mutual TLS handshake.
- `remove_user` revokes a running user's data channel.
- CA, certificate and key material never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `openvpn` | packet layer vs `ssl_pkt.c`: opcode/key-id packing, reliable ACK block, session ids, server HARD_RESET_V2 body, TCP framing |
| `openvpn_inbound` | 1. full 2.x TCP client (BoringSSL mutual TLS, tls-ekm, PUSH round, P_DATA_V2 AES-256-GCM) relaying inner TCP / UDP / ICMPv4; 2. classic `openvpn_PRF` + CHACHA20-POLY1305 negotiation + SHA-256 cert fingerprint auth; 3. unregistered CN rejection; 4. untrusted CA rejection; 5. `remove_user` revocation |

## 10. Performance

One AEAD per `P_DATA_V2` packet plus the user-space stack; inner flows ride the SDK data plane. See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared techniques; no OpenVPN-specific baseline is published yet.
