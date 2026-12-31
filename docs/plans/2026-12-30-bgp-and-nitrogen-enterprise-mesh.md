# Nitrogen encrypted peer links and MP-BGP routing

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/kerlico, kerlico/nitrogen

## Goal

Connect Kerlico servers as IPv4 and IPv6 routers. Nitrogen authenticates the server at the other end of each link and carries IP packets and a BGP byte stream over direct TCP or an existing landing. Direct domestic links run standard enterprise IPsec-over-TCP (`RFC 9329` IKEv2/ESP on TCP `4500`) or ShangMi IPsec-over-TCP (`GM/T 0022-2023` IKEv2/ESP on TCP `4500`) with zero cleartext domain names, zero cleartext certificates and wire behavior matching a routed tunnel-mode IPsec gateway. Links carried inside an encrypted landing use lightweight native Noise framing. The server can attach a single host `TUN` or forward between peers entirely in user space. A host with only proxy inbounds keeps its existing routing, privileges and listeners.

## Context

A landing supplies a byte stream to a destination. It may pool several streams on one connection, terminate encryption before reaching the destination or provide no encryption at all. The [SOCKS5 dialer](https://github.com/kerlico/socks/blob/927357a/src/socks.cpp#L798) returns a TCP stream after `CONNECT`. The [AnyTLS pool](https://github.com/kerlico/anytls/blob/f1178dd/src/anytls.cpp#L1298) and [Hysteria2 dialer](https://github.com/kerlico/hysteria2/blob/07ad37d/src/hy2.cpp#L4432) can share a transport between streams.

Direct server-to-server links across domestic clouds face different constraints from cross-border links:

- Pure UDP tunnels (`WireGuard`, `IPsec/UDP 4500`) suffer carrier UDP QoS throttling across provincial boundaries, while cloud VPC virtual switches often drop raw `ESP` (IP protocol `50`), `GRE` (protocol `47`), `IPIP` (protocol `4`) and `VXLAN` (`UDP 4789`).
- Data-center compliance DPI (`ISM`) extracts cleartext HTTP `Host` headers and TLS `ClientHello` `SNI` values across TCP ports to enforce ICP domain filing, line-rate decapsulates unencrypted `GRE` and `VXLAN` headers to inspect inner flows, and can inspect cleartext `Certificate` payloads in TLS 1.2 or TLCP 1.1 (`GM/T 0024` / `GB/T 38636` `0x0101`) handshakes. By contrast, IKEv2 over TCP (`RFC 9329` and `GM/T 0022-2023` on TCP `4500`) completes ephemeral Diffie-Hellman key agreement in `IKE_SA_INIT` and encrypts all peer identities, certificates and traffic selectors inside `IKE_AUTH` `SK` payloads, exposing zero domain names and zero certificate fields on the wire.
- Cross-border public links actively fingerprint cleartext IKE handshakes on unapproved endpoints, so cross-border links dial outbound through an existing censorship-resistant `Landing` (`vless`, `anytls`, `mieru`, `hysteria2`).

Nitrogen therefore authenticates and encrypts every stream, including loopback connections and streams opened through a landing. Encryption spans the two Nitrogen peers. A transit router decrypts each packet, applies routing policy, updates its hop count and encrypts it for the next peer. Applications that need confidentiality from the transit router still need end-to-end encryption. Observers can see connection endpoints, timing and outer frame sizes.

## Design

### Link and routing boundaries

```mermaid
flowchart LR
    H["Host TUN"] <--> F["IPv4 and IPv6 FIB"]
    B["MP-BGP speaker"] -->|"resolved routes"| F
    F -->|"owned routes"| K["KernelRouteSync"]
    B <-->|"BgpByteChannel"| C["Control slot 0"]
    F <-->|"IP packets"| D["Shared slot 0 or data slots 1..N"]
    C <--> N["Nitrogen peer authentication and framing"]
    D <--> N
    N <--> O["Direct TCP 4500 or landing"]
    O <--> P["Remote Kerlico server"]
```

A `PeerLink` represents one authenticated neighbor. Each direction carries IP traffic even when only one side can dial. When `streams` is `0` (the default on `ipsec-tcp` and `gm-ipsec-tcp`), a single TCP connection (`slot = 0`) multiplexes control and IP traffic behind strict priority queuing so the link presents one outer `TCP 4500` tunnel on the wire. When `streams` is `1..16` (default `4` on `noise`), the dialer opens one dedicated control stream (`slot = 0`) and `streams` dedicated data streams (`slot = 1..streams`). The listener accepts all streams of a peer on one configured socket. The two ends use the same link identifier, security profile and reciprocal peer identities. Local names can differ.

The routing engine owns the BGP state, prefix policy and forwarding table. Nitrogen owns the transport and never interprets an UPDATE. The overlay FIB is separate from proxy nodes' `OutboundChoice` rules. [The current server architecture](../architecture.md#53-the-module-contract) remains in effect for proxy nodes.

### Native Nitrogen v1 encryption

The default profile is `framing: "noise"`, intended for links carried over `via: "landing:<name>"` or private networks where minimal framing overhead (`19` bytes per packet) and zero IKE state are preferred. Nitrogen defines stream binding, records and recovery. [Noise Protocol Framework revision 34](https://noiseprotocol.org/noise.html) defines the handshake, key schedule and transport cipher states. This profile needs no DNS name, certificate authority or TLS listener.

#### Identity and key material

| Material | Ownership and use |
|---|---|
| Static X25519 key pair | Each endpoint generates a dedicated pair with BoringSSL `X25519_keypair`. Distribute only the 32-byte public key over an authenticated administrative channel. Pin the other endpoint's public key in `peerPublicKey`. |
| `linkId` | A stable, public 16-byte identifier, unique per configured adjacency. Both ends use the same value. It separates parallel links between the same servers. |
| Optional PSK | A separate 32-byte random secret per adjacency, generated with `RAND_bytes`. Setting `pskFile` selects `IKpsk2` on both peers. A password, proxy account or landing credential is never a PSK. |
| Ephemeral X25519 key pair | Generate a fresh pair on each side of **every** stream handshake, including retries and replacement sockets. Discard the private value after the handshake. |
| Traffic keys | Noise `Split()` produces a pair of 32-byte keys for this stream alone. The first protects dialer-to-listener records and the second protects listener-to-dialer records. |

Select the full protocol name from local configuration before reading any network bytes. The default suite for `noise` is `Noise_IK_25519_ChaChaPoly_SHA256`.

| `cipher` | Without `pskFile` | With `pskFile` |
|---|---|---|
| `chacha20-poly1305` | `Noise_IK_25519_ChaChaPoly_SHA256` | `Noise_IKpsk2_25519_ChaChaPoly_SHA256` |
| `aes-256-gcm` | `Noise_IK_25519_AESGCM_SHA256` | `Noise_IKpsk2_25519_AESGCM_SHA256` |

The protocol name initializes Noise's symmetric state. The exact prologue is ASCII `kerlico/nitrogen/v1` without a terminator followed by the 16 decoded `linkId` bytes. Use Noise's SHA-256 transcript and HMAC-SHA-256 HKDF operations, including the PSK pattern's additional `MixKey` operations on ephemeral keys. Leave the chaining key, handshake hash and AEAD nonce transitions to the Noise state machine. Use the SDK's BoringSSL `kerlico-crypto` for X25519, SHA-256, HMAC, random generation and AEAD. Fail on any failed DH operation or invalid authenticator. Never retry with a weaker suite, an omitted PSK or cleartext.

#### Handshake and admission

```mermaid
sequenceDiagram
    participant D as Dialer
    participant L as Listener
    D->>L: M1 (96 bytes, empty handshake payload)
    L->>L: Check dialer static public key against the configured pin
    L-->>D: M2 (48 bytes, empty handshake payload)
    D->>D: Authenticate M2 and split cipher states
    D->>L: Encrypted OPEN on the first control stream
    L-->>D: Encrypted OPEN_OK with session ID, data slot count and MTU
    loop Each dedicated data slot 1..count on a fresh stream
        D->>L: Independent M1
        L-->>D: Independent M2
        D->>L: Encrypted ATTACH with session ID, slot and generation
        L-->>D: Encrypted ATTACH_OK
    end
```

Every handshake message has a two-byte big-endian length followed by exactly that many Noise bytes. The length excludes itself. The responder static public key is the IK pre-message. M1 uses `e, es, s, ss` and M2 uses `e, ee, se` with a final `psk` token for `IKpsk2`. Both handshake payloads are empty and authenticated. The length prefixes are `00 60` and `00 30` respectively. There is no early application data.

The listener compares the decrypted initiator static key with its pin using `CRYPTO_memcmp`. The dialer authenticates the listener through its preconfigured responder key and successful M2 processing. Successful M1 processing alone grants no authority to create a session, replace a stream or advertise a route. Only a valid first transport record under the fresh keys can change link state. Allow at most 32 pending handshakes per listener. Set a 10-second deadline from acceptance through the first authenticated binding and a separate 10-second opening timeout from `OPEN_OK` to the first data attachment when `count > 0`. Close failed candidates without changing a live session.

#### Encrypted records

After `Split()`, each Noise transport message carries one Nitrogen record. All Nitrogen integers use network byte order. Noise's internal encodings follow the selected suite.

| Wire offset | Size | Contents |
|---|---|---|
| 0 | 2 bytes | `L`, the number of following bytes, including the tag. Authenticate these exact two bytes as associated data. |
| 2 | `L - 16` bytes | Ciphertext of a one-byte `kind` followed by the body. The record kind, session bindings, BGP bytes and IP headers are encrypted. |
| `2 + L - 16` | 16 bytes | Full AEAD tag. |

The plaintext limit is 16,384 bytes. Read exactly two bytes, require `17 <= L <= 16400` before allocating, then collect precisely `L` bytes. For an IP packet of `P` bytes the complete native record occupies `P + 19` bytes. A 1,360-byte IP packet yields a 1,379-byte record with length prefix `05 61`. No TCP, IP or landing overhead is included in that count.

```text
plaintext = u8(kind) || body
header    = be16(size(plaintext) + 16)
wire      = header || tx.EncryptWithAd(header, plaintext)
plaintext = rx.DecryptWithAd(header, wire[2:])
```

Use the post-handshake `CipherState` operations with explicit associated data. A Noise wrapper that always supplies empty transport AD cannot implement this record format directly. Each direction starts at counter zero. Noise encodes its 96-bit nonce as four zero bytes followed by the 64-bit counter, little-endian for ChaChaPoly and big-endian for AESGCM. The peer infers the counter from record order. There is no nonce or key identifier on the wire.

Each stream has exactly one transmit cipher owner and one receive cipher owner. Queue plaintext before sealing. Once sealed, retain the exact ciphertext and write cursor across short writes. Finish that record or close the stream. A single reader authenticates a complete record before dispatching any plaintext. Invalid lengths, truncated records, failed authentication, unknown kinds and illegal slot transitions terminate that stream. Never scan for another frame boundary, roll back a counter or reuse a cipher state on a different stream.

#### Worked wire example

These public, deterministic inputs describe the default `noise` suite. They are exclusively for reproducing the encoding. The four 32-byte X25519 private inputs are consecutive byte ranges in ascending order, inclusive on both ends. Use `00..1f` for the dialer static key, `20..3f` for the listener static key, `40..5f` for the dialer ephemeral key and `60..7f` for the listener ephemeral key. Derive the public keys with X25519. Set `linkId` to `00112233445566778899aabbccddeeff` and omit the PSK.

The first dialer transport record requests four data slots and MTU 1,360. The listener assigns session ID `10..1f`. The next dialer record is a probe with token one. All wire values include their two-byte lengths.

```text
handshake hash       b9b934bdd976c1f23b124d48d70a8d39012c18433a21cef1592d836ce6a764cf
OPEN       tx=0      01040550
wire                 0014d20781fac4196774240ce5256d487db0d2fa341d
OPEN_OK    tx=0      02101112131415161718191a1b1c1d1e1f040550
wire                 0024865a8ce117391f4d7a3385426b788715c7d5a408543dda6122c09eadb1218ca23dd01c33
PING       tx=1      200000000000000001
wire                 001923d2823395fd141880a93a79b4350ee17f9c6668e534d357b5
```

The first two records use counter zero under different keys. The second dialer record illustrates counter advancement independent of the other direction. Never select deterministic ephemeral keys in a live process.

#### Key lifetime and rotation

- On `noise`, replace each stream with a fresh full handshake before the earlier of `rekeySeconds` (default `3,600` seconds) and `2^24` records in either direction. Start replacement by `90%` of the time budget (with `±10%` uniform jitter across slots) or `2^23` records. The dialer opens the replacement socket and the listener can send `REPLACE` on the affected stream. Keep the existing stream usable during the handshake; at a hard bound, close it even if replacement failed.
- On `ipsec-tcp` and `gm-ipsec-tcp`, keep the long-lived TCP `4500` connection open and rekey **in-band** like a standard IPsec gateway: rekey Child SAs via `CREATE_CHILD_SA` before `rekeySeconds ± 10%` or `2^24` ESP packets, and rekey the parent IKE SA in-band via `CREATE_CHILD_SA` ([RFC 7296 §2.8](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8)) before `8 * rekeySeconds ± 10%`, retiring superseded SAs with `INFORMATIONAL` `DELETE`. Open a replacement TCP socket only when the underlying TCP stream closes or stalls.
- Count every sealed or authenticated packet toward key budgets. Start timers from key activation on a monotonic clock. Both endpoints enforce hard bounds locally. Changing a session ID or resetting a counter never refreshes a key.
- Retire handshake secrets as soon as transport keys are derived. Destroy old cipher contexts after their last outstanding I/O operation. Use `OPENSSL_cleanse` (and explicit volatile zeroization on ShangMi state) for temporary private material and release queued plaintext on shutdown. Persist only provisioned credentials. Restarting either process requires new handshakes.
- A static key, certificate, peer pin or PSK change invalidates the whole session and its retransmission state. For a planned identity change, provision a second adjacency with a distinct `linkId` and credentials, shift routing preference and retire the old adjacency. On revocation, immediately remove the affected next hop, close all associated streams and erase their session state.

### Session records and reconnection

Every profile exchanges the same logical session records. In the table, `u8`, `u16` and `u64` are unsigned. `sid` is a 16-byte random value generated by the listener for each new session. When `count == 0`, `slot = 0` carries both control and IP traffic on one TCP connection. When `count > 0`, `slot = 0` carries control only and `slot = 1..count` carry IP traffic only. A generation is a monotonically increasing `u64` scoped to a session and slot.

| Kind | Body in order | Meaning |
|---|---|---|
| `01 OPEN` | `count:u8, mtu:u16` | First record from the dialer on a new control stream. `count` is `0` (shared single stream) or `1..16` (dedicated data slots). |
| `02 OPEN_OK` | `sid, count:u8, mtu:u16` | Listener chooses the smaller configured `count` (`0` if either side configures `streams: 0`) and `mtu`. Both must remain in range. |
| `03 ATTACH` | `sid, slot:u8, generation:u64, rxNext:u64` | First record on a dedicated data stream (`slot = 1..count`) or replacement stream for `slot = 0`. `rxNext` is zero for `slot > 0`. |
| `04 ATTACH_OK` | `sid, slot:u8, generation:u64, rxNext:u64` | Listener echoes the binding and supplies its own receive offset. |
| `10 BGP_DATA` | `offset:u64, bytes[1..16375]` | Slot `0` only. Sequence space counts BGP bytes across record boundaries. |
| `11 BGP_ACK` | `rxNext:u64` | Slot `0` only. Cumulative acknowledgement of contiguous bytes retained by the receiver. |
| `20 PING`, `21 PONG` | `token:u64` | Echo on the same stream and generation (`noise` liveness or explicit `telemetryRouting` RTT sampling). |
| `22 REPLACE` | Empty | Listener requests stream replacement (`noise`). Coalesce duplicate requests. |
| `40 IPv4`, `60 IPv6` | One complete IP packet no larger than the negotiated MTU | Data slots `1..count`, or `slot = 0` when `count == 0`. Require the matching IP version and exact declared packet length. |

Kind codes are hexadecimal. A slot carries no BGP or IP traffic until its opening exchange succeeds. Offsets start at zero in each direction. The initial `slot = 0` generation is zero. The first attachment on `slot = 1..count` (or first TCP replacement of `slot = 0`) uses generation one. The dialer increments the generation for every new attachment attempt, including retries after a lost reply. Exhaustion ends the session. Never wrap a counter.

**Admission.** Index a session by local link, verified peer identity, selected profile and `sid`. A session ID alone authorizes nothing. Reject unknown sessions, out-of-range slots, mismatched credentials and stale generations. A new `OPEN` cannot displace an active session. Expire an unconfirmed opening if `slot = 0` closes or, when `count > 0`, no data slot attaches within the opening timeout. Allow one pending candidate per slot and serialize publication with retirement of the previous generation. Ignore delayed callbacks from retired generations. A failed candidate leaves the incumbent intact until cutover.

**Control continuity.** Each direction maintains `txBase`, `txNext` and a 64 KiB ring of unacknowledged BGP bytes. The receiver advances `rxNext` only after the bytes enter its bounded, session-owned input queue. Keep the BGP parser and partially received message across stream replacement. Pause the producer when the ring fills. Reserve capacity to send acknowledgements and transport probes independently. Initialize `txBase = txNext = rxNext = 0`. Enqueuing BGP bytes advances `txNext`. A valid `BGP_ACK` advances `txBase` and frees the acknowledged prefix. Reject gaps, overlapping bytes and acknowledgements outside the retained interval. A full queue cannot block the BGP event loop.

1. Freeze the old `slot = 0` stream at a record boundary. Discard incomplete ciphertext and preserve all unacknowledged BGP plaintext in the ring. Bind the new stream with a fresh handshake and `ATTACH` for slot zero. Each peer snapshots its receive position after fencing old callbacks.
2. Require the peer's `rxNext` to fall within the retained interval `[txBase, txNext]`. Acknowledge only contiguous data. On the new stream, encrypt the suffix starting at the peer's offset under the fresh keys, then send new bytes. Never transfer ciphertext, counters or keys to the new stream.
3. An impossible offset, lost parser state, expired grace period or peer restart closes the BGP channel and withdraws its routes. Discard the old session and begin with `OPEN` and a new BGP OPEN exchange. Only valid BGP messages refresh the HoldTimer. Resuming transport or receiving a probe does not refresh it.

**Data continuity.** Mark a failed data carrier unavailable before selecting the next packet's path. Recover it with a fresh authenticated `ATTACH`. During planned stream replacement stop assigning packets to the old writer and drain it within the key budget. Drop any leftover packets on retirement. IP has no replay buffer. Reassignment can lose or reorder packets, and upper layers retain their normal recovery behavior.

### Enterprise IPsec-over-TCP profiles

`framing` selects one fixed wire format on a listener (`noise`, `ipsec-tcp` or `gm-ipsec-tcp`). There is no traffic sniffing or automatic fallback. Both IPsec profiles run over TCP port `4500` by convention using [RFC 9329](https://www.rfc-editor.org/rfc/rfc9329.html) encapsulation (`IKETCP`), share one in-process user-space IKEv2 and tunnel-mode ESP engine inside `kerlico/nitrogen`, require zero kernel `XFRM` / `PF_KEY` privileges, and expose **zero** cleartext domain names, certificates or peer identifiers on the wire.

| Profile | Standard | Default IKEv2 & ESP suite | Outer TCP + ESP size for IP packet `P` |
|---|---|---|---|
| `ipsec-tcp` | `RFC 9329` + `RFC 7296` IKEv2 + `RFC 4303` ESP | `AES-256-GCM-16` + `PRF_HMAC_SHA2_256` + `ECP_256` (`Group 19`) | `P + 36..39` B (`78` B for `40` B ACK; `1,398` B for `1,360` B IP) |
| `gm-ipsec-tcp` | `GM/T 0022-2023` IPsec VPN over `RFC 9329` `IKETCP` | `SM4-GCM` + `PRF_HMAC_SM3` + `sm2p256v1` dual-SM2 | `P + 36..39` B (`78` B for `40` B ACK; `1,398` B for `1,360` B IP) |

```mermaid
sequenceDiagram
    participant D as Dialer
    participant L as Listener
    D->>L: "IKETCP" (6 bytes, dialer only)
    D->>L: be16(len) || 0x00000000 || IKE_SA_INIT (SA, KE, Ni, NAT_DETECTION_*, FRAG)
    L-->>D: be16(len) || 0x00000000 || IKE_SA_INIT (SA, KE, Nr, NAT_DETECTION_*, FRAG)
    D->>L: be16(len) || 0x00000000 || IKE_AUTH SK{IDi, CERT/AUTH, SA, TSi=0/0+::/0, TSr=0/0+::/0}
    L-->>D: be16(len) || 0x00000000 || IKE_AUTH SK{IDr, CERT/AUTH, SA, TSi, TSr}
    D->>L: be16(len) || ESP(NextHdr=253, padded OPEN + linkId)
    L-->>D: be16(len) || ESP(NextHdr=253, padded OPEN_OK + linkId)
    D<<->>L: be16(len) || ESP(NextHdr=4 raw IPv4 / NextHdr=41 raw IPv6 / NextHdr=253 BGP)
    D<<->>L: be16(len) || 0x00000000 || INFORMATIONAL SK{} (idle DPD) and CREATE_CHILD_SA
```

**Direct tunnel-mode ESP mapping (zero inner-envelope bloat).** Both IPsec profiles negotiate standard routed tunnel-mode Traffic Selectors covering `0.0.0.0–255.255.255.255` and `::–ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff` and demultiplex inside the AEAD-encrypted ESP trailer `Next Header` byte ([RFC 4303 §2.1](https://www.rfc-editor.org/rfc/rfc4303.html#section-2.1)):

- `Next Header = 4` (`IPPROTO_IPIP`) carries the **raw inner IPv4 packet directly** as the ESP payload (`0` Nitrogen header bytes), and `Next Header = 41` (`IPPROTO_IPV6`) carries the **raw inner IPv6 packet directly** (`0` Nitrogen header bytes). Every forwarded IPv4 and IPv6 packet therefore has the exact byte length of a native tunnel-mode IPsec gateway (`2` B RFC 9329 length + `4` B `SPI` + `4` B `Seq` + `8` B explicit IV + 4-byte-aligned `[IP || pad(0..3) || PadLen(1) || NextHdr(1)]` + `16` B ICV).
- `Next Header = 59` (`IPPROTO_NONE`) denotes an [RFC 4303 §2.6](https://www.rfc-editor.org/rfc/rfc4303.html#section-2.6) dummy packet and is discarded silently after ESP authentication.
- `Next Header = 253` ([RFC 3692](https://www.rfc-editor.org/rfc/rfc3692.html) private protocol number, encrypted inside the ESP trailer and never visible on the wire) carries Nitrogen control records (`01` through `21`). Encode `OPEN`, `OPEN_OK`, `ATTACH` and `ATTACH_OK` as `kind || linkId[16] || body` and compare `linkId` in constant time before accepting the binding; encode `BGP_DATA`, `BGP_ACK`, `PING` and `PONG` as `kind || body`. When sealing a `Next Header = 253` record shorter than `60` bytes, use standard [RFC 4303 §2.4](https://www.rfc-editor.org/rfc/rfc4303.html#section-2.4) ESP `Padding` (`PadLen <= 255`) to pad `BGP_ACK` (`9` B) to `44` B ciphertext (`78` B outer frame, matching a `40` B inner TCP ACK) and `OPEN` / `OPEN_OK` / `BGP_DATA` `KEEPALIVE` to `64..100` B ciphertext (`98..134` B outer frame, matching an inner TCP/IP BGP packet over VTI IPsec).

#### `ipsec-tcp`

Implement [RFC 9329](https://www.rfc-editor.org/rfc/rfc9329.html) TCP encapsulation of [IKEv2](https://www.rfc-editor.org/rfc/rfc7296.html) and [ESP](https://www.rfc-editor.org/rfc/rfc4303.html) on BoringSSL `kerlico-crypto`. Only the dialer sends the 6-byte ASCII `IKETCP` (`49 4b 45 54 43 50`) stream prefix. Every subsequent frame begins with a two-byte big-endian `Length` that **includes** the two length bytes and, for IKE control frames (`SPI == 0`), the four-byte `00 00 00 00` non-ESP marker. Close connections with a mismatched prefix or invalid length after bounded draining without cleartext replies.

- Default `IKE_SA_INIT` and Child SA proposals to [AES-256-GCM with a 16-byte ICV](https://www.rfc-editor.org/rfc/rfc4106.html) (`ENCR_AES_GCM_16`, ID `20`), `PRF_HMAC_SHA2_256` (ID `5`) and `ECP_256` (`DH Group 19`, `secp256r1`), including standard `NAT_DETECTION_SOURCE_IP`, `NAT_DETECTION_DESTINATION_IP`, [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html) `IKEV2_FRAGMENTATION_SUPPORTED` and [RFC 7427](https://www.rfc-editor.org/rfc/rfc7427.html) `SIGNATURE_HASH_ALGORITHMS` notifications so cleartext `IKE_SA_INIT` messages match enterprise hardware gateways. Support explicit `cipher: "chacha20-poly1305"` ([RFC 7634](https://www.rfc-editor.org/rfc/rfc7634.html), ID `28`) and `ikeDhGroup: "x25519"` (`DH Group 31`, [RFC 8031](https://www.rfc-editor.org/rfc/rfc8031.html)).
- Authenticate `localId` and `peerId` inside the encrypted `IKE_AUTH` `SK` payload (supporting [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html) `SKF` encrypted fragmentation when certificates are carried) using one configured credential mode: a unique 32-byte random PSK (`pskFile`), an X.509 certificate pair verified against `caFile` (`signCertFile` and `signKeyFile`), or a pinned Ed25519 key ([RFC 8420](https://www.rfc-editor.org/rfc/rfc8420.html), `privateKeyFile` and `peerPublicKey`). Require distinct credentials per adjacency and keep signing keys, DH keys and ESP traffic keys separate.

#### `gm-ipsec-tcp`

Implement `GM/T 0022-2023` (*IPsec VPN Technical Specification*) over the same [RFC 9329](https://www.rfc-editor.org/rfc/rfc9329.html) `IKETCP` TCP `4500` framing, `RFC 7383` encrypted fragmentation and tunnel-mode ESP mapping as `ipsec-tcp`, parameterized with ShangMi algorithms (`SM2`, `SM3`, `SM4`).

- Perform ephemeral key agreement on `sm2p256v1` (`GB/T 32918.3` / `GM/T 0003.3`, OID `1.2.156.10197.1.301`), exchanging 64-byte uncompressed `(x, y)` ephemeral SM2 points in `KE` with `Ni` and `Nr`, and derive `SKEYSEED`, `SK_*` and Child SA `KEYMAT` exclusively with `PRF_HMAC_SM3` (`GB/T 32905` / `GM/T 0004`, 256-bit output).
- Default both IKE `SK` encryption and ESP tunnel protection to `SM4-GCM` (`GB/T 32907` and `GB/T 36624`, 128-bit key, 4-byte salt, 8-byte explicit per-packet IV, 8-byte `SPI || SeqNum` AAD and 16-byte tag) under `GM/T 0022-2023`. Support explicit `cipher: "sm4-cbc"` (`128-bit` `SM4-CBC` with `16-byte` explicit IV, 16-byte CBC block padding and `HMAC-SM3` integrity) for policies pinned to legacy `GM/T 0022-2014` suites.
- Authenticate peers inside the encrypted `IKE_AUTH` `SK` / `SKF` payload using `GM/T 0015` dual SM2 identities — separating the **signing** SM2 key/certificate (`SM2-with-SM3` `ZA || M` signature using default user ID `"1234567812345678"`) from the **encryption** SM2 key/certificate bound to key establishment — or using an explicit 32-byte `pskFile`. All `CERT` and `ID` payloads travel strictly inside `IKE_AUTH` encryption, never in cleartext. Never use the signing private key for decryption or key encipherment, and never use the encryption private key to sign `AUTH`.
- Ship one canonical `GM/T 0022-2023` Transform ID mapping by default and allow optional numeric overrides in `gmTransforms` (`encr`, `prf`, `integ`, `dh` in the private-use `128..255` / `1024..65535` ranges) so `IKE_SA_INIT` proposals can match specific domestic hardware gateway registries. Reject unauthenticated downgrades or mixed international/ShangMi proposals.

#### ShangMi dual-certificate and direct-key provisioning

`gm-ipsec-tcp` accepts two dual-SM2 provisioning modes through the same startup validator:

1. **External PKI dual-certificate mode (`signCertFile`, `signKeyFile`, `encCertFile`, `encKeyFile`, `caFile`)**: Load PEM-encoded `GM/T 0015` X.509v3 SM2 certificates (`sm2p256v1` `1.2.156.10197.1.301`, `sm2sign-with-sm3` `1.2.156.10197.1.501`), verify `caFile` signatures, validity timestamps and separated `KeyUsage` bits (`digitalSignature` / `nonRepudiation` on `signCert`; `keyEncipherment` / `dataEncipherment` / `keyAgreement` on `encCert`), and optionally pin `peerSignPublicKey` on top of CA validation.
2. **Direct SM2 key mode (`signKeyFile`, `encKeyFile`, `peerSignPublicKey`, `peerEncPublicKey`)**: Provision two distinct 32-byte Base64 SM2 private keys locally and pin the peer's two Base64 SM2 public keys (`33`-byte compressed or `65`-byte uncompressed) inline with zero external CA files. At startup, Nitrogen deterministically synthesizes compliant in-memory `GM/T 0015` X.509v3 signing and encryption certificates (`sm2sign-with-sm3`, separated `KeyUsage`, neutral enterprise `Subject` / `Issuer` DNs derived from `localId` with no software-identifying strings) for the encrypted `IKE_AUTH` exchange while verifying the peer's pinned signing and encryption public keys with `CRYPTO_memcmp`.

Reject configurations that mix partial certificate and direct-key fields, reuse the same SM2 key pair for signing and encryption, supply expired PEM certificates or omit peer verification.

### Stream scheduling, traffic shaping and link health

- **Single-connection default on enterprise IPsec (`streams: 0`)**: `ipsec-tcp` and `gm-ipsec-tcp` default to `streams: 0`, opening **one** long-lived `TCP 4500` connection (`OPEN` `count = 0`) that carries one IKE SA, one pair of active tunnel-mode Child SAs, BGP control records and forwarded IP packets — matching the 1-connection topology of a physical site-to-site IPsec gateway. `slot = 0` maintains a high-priority bounded control queue drained strictly ahead of the IP packet queue and sets `TCP_NOTSENT_LOWAT` (`64 KiB` where supported) on direct TCP sockets so bulk IP transfers cannot build multi-megabyte kernel `SO_SNDBUF` delays ahead of BGP `KEEPALIVE` or IKE DPD frames.
- **Multi-stream flow striping (`streams: 1..16`, default `4` on `noise`)**: `slot = 0` carries only BGP and slot-0 probes while `slot = 1..count` carry IP flows selected via a stable per-link keyed flow hash and rendezvous hashing over healthy data slots. Cache slot bindings for active 5-tuple flows (or `(src, dst, proto, frag_id)` across all IP fragments), reassigning only flows on a failed slot. When `streams >= 1` is explicitly configured on `ipsec-tcp` or `gm-ipsec-tcp`, pace initial attachment of data slots `1..count` by `50..250 ms` uniform random intervals instead of bursting parallel `IKETCP` handshakes in the same millisecond.

**Protocol-native, activity-suppressed liveness checking.** Every stream tracks monotonic `lastRxAuthenticatedNs` advancing on any cryptographically authenticated inbound frame:

- **Native IKEv2 DPD on `ipsec-tcp` and `gm-ipsec-tcp`**: Follow [RFC 7296 §2.4](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.4) liveness rules. Default `probeIntervalMs` to `30,000 ms` (`±25%` uniform random jitter per timer arm, `probeTimeoutMs: 90,000 ms`). When the timer fires and `telemetryRouting` is `false`, send nothing if `lastRxAuthenticatedNs` advanced since the previous check; otherwise emit a standard encrypted **empty IKEv2 `INFORMATIONAL` DPD request** (`00 00 00 00` non-ESP marker) and require the peer's authenticated empty `INFORMATIONAL` response within `probeTimeoutMs`. Always answer inbound `INFORMATIONAL` DPD requests immediately. No Nitrogen `PING` or `PONG` ESP frames are sent when `telemetryRouting` is `false`.
- **Session `PING` / `PONG` on `noise` (and explicit `telemetryRouting`)**: On `noise`, default `probeIntervalMs` to `1,000 ms` (`±25%` jitter, `probeTimeoutMs: 3,000 ms`), suppressing `PING` whenever `lastRxAuthenticatedNs` advanced during the interval unless `telemetryRouting` is `true`. Under strictly unidirectional traffic, the silent receiver's peer sees `lastRxAuthenticatedNs` stall and triggers one liveness exchange at the deadline, catching one-way blackholes without continuous heartbeat noise during bidirectional traffic.

Expose queue drops, stalls, active slots and per-slot RTT separately. These are application observations. TCP retransmission can hide network loss, so probe timeouts never become a packet-loss estimate.

```mermaid
stateDiagram-v2
    [*] --> Down
    Down --> Binding : OPEN accepted
    Binding --> Ready : first usable data carrier
    Binding --> Down : open timeout or control lost
    Ready --> NoData : last dedicated data slot lost
    NoData --> Ready : data slot recovers
    Ready --> Recovering : slot 0 interrupted
    Recovering --> Ready : slot 0 resumed
    Recovering --> Down : grace expires or no data remains
    NoData --> Down : control lost
    Ready --> Down : session revoked
    Down --> [*] : stopped
```

Keep control continuity, usable data capacity and BGP state as distinct variables. Publishing a next hop requires an established BGP session, an authorized prefix, at least one usable data carrier and a live or resumable control channel. A slot becomes usable after authenticated binding (`OPEN_OK` on `count == 0`, or `ATTACH_OK` plus initial exchange on `slot = 1..count`). Enforce an absolute response deadline on every emitted liveness check even while writes queue, and remove a stalled slot from scheduling. Require a new authenticated exchange before reuse.

- **No data (`count > 0`).** Invalidate the forwarding next hop immediately, select a viable alternate and update advertisements and kernel routes. Keep `slot = 0` available for recovery. Do not advertise reachability across a link without data capacity. Each endpoint detects failure independently, including one-way stalls.
- **Control interrupted (`slot = 0` lost).** When `count > 0` and dedicated data slots survive, keep existing routes only until the earlier of `fastFailoverMs` and the BGP HoldTimer. When `count == 0`, losing `slot = 0` also removes the sole data carrier, so suspend packet forwarding immediately while allowing BGP stream continuity recovery within `fastFailoverMs`. The deadline starts on the first failure and retries cannot extend it. On expiry reset the BGP session and discard its learned paths.
- **No session.** Stop dispatch, withdraw routes and cancel all outstanding dials. The dialer uses bounded exponential backoff with jitter. Authentication errors never trigger a change of security profile.

A direct TCP dial gives each stream its own socket. A pooled landing may put several streams on one connection. Track carrier sharing as `dedicated`, `shared` or `unknown` when supplied by the dialer. Report isolation only for a confirmed dedicated transport. A shared TCP connection can block several streams together. QUIC streams still share connection-level resources.

### Routing and host integration

```mermaid
flowchart LR
    P["PeerLink BGP channel"] --> R["Import policy and Adj-RIB-In"]
    E["External BGP TCP session"] --> R
    R --> V["Resolve next hops and select paths"]
    V --> L["Loc-RIB"]
    L --> X["Export policy per neighbor"]
    L --> F["Immutable IPv4 and IPv6 FIB"]
    F --> K["Owned host routes"]
    T["TUN or peer packet"] --> S["Length and source policy"]
    S --> Q["Longest prefix match"]
    F --> Q
    Q --> H["Local TUN or host gateway"]
    Q --> A["Healthy egress PeerLink"]
```

One event loop owns the BGP finite-state machines, RIBs and path selection. Build the FIB from resolved routes. A live slot check on the transmit path prevents stale snapshots from forwarding to a retired link. Route withdrawals and next-hop loss trigger recomputation independently of the BGP timers.

#### BGP sessions and policy

- Run [BGP-4](https://www.rfc-editor.org/rfc/rfc4271.html) over `BgpByteChannel` or an explicitly configured external TCP session. External TCP peers are outside Nitrogen encryption. Bind them to a protected interface, restrict source addresses and use a protected network path. Use standard OPEN, UPDATE, KEEPALIVE and NOTIFICATION messages. Validate negotiated capabilities, message lengths and attributes, apply [RFC 7606](https://www.rfc-editor.org/rfc/rfc7606.html) UPDATE error handling, and enforce prefix limits before publishing routes. Use 4,096-byte messages unless both sides negotiate extended messages. OPEN remains limited to 4,096 bytes.
- Negotiate IPv4 and IPv6 unicast with [MP-BGP](https://www.rfc-editor.org/rfc/rfc4760.html) and four-octet ASNs with [RFC 6793](https://www.rfc-editor.org/rfc/rfc6793.html). Use `AS_TRANS`, `AS4_PATH` and `AS4_AGGREGATOR` where required for older speakers. A peer's configured ASN must match OPEN. A `PeerLink` can carry either iBGP or eBGP.
- Each Nitrogen peer assigns its end of the virtual link the IPv6 address `fe80::aefe:HHHH:LLLL`, where `HHHH` and `LLLL` are the high and low 16 bits of its BGP identifier in hexadecimal. Scope link-local next hops to the receiving interface or authenticated link. [RFC 8950](https://www.rfc-editor.org/rfc/rfc8950.html) permits an IPv6 next hop for IPv4 NLRI after Extended Next Hop negotiation. Sending a lone link-local next hop also requires [Link-Local Next Hop Capability](https://www.iana.org/assignments/capability-codes/capability-codes.xhtml) negotiation. Otherwise use a configured reachable numbered next hop for that family or suppress its advertisements. Never export an interface-scoped address to an unrelated peer.
- Apply explicit import and export allowlists per neighbor. Empty lists deny all. A CIDR string matches that exact prefix. An object with `prefix` and `maxLength` may authorize more-specific networks. A default route requires an explicit exact `0.0.0.0/0` or `::/0` entry. Reject reserved destinations, the local AS in the path, local interface addresses and conflicting local origins. Private enterprise prefixes are valid when explicitly authorized.
- Resolve next hops before ranking candidates. Reject loops, unreachable gateways and paths whose only resolution traverses their own overlay. A directly attached peer resolves to its `PeerLink`. An external next hop needs an independently reachable host gateway and TUN delivery path. A pure transit router suppresses routes it cannot forward. For [route reflection](https://www.rfc-editor.org/rfc/rfc4456.html), enforce client rules, `ORIGINATOR_ID` and `CLUSTER_LIST` loop checks. Resolve the original next hop independently of the reflector.
- Prefer higher local preference, then enabled AIGP cost, shorter AS path, lower origin, comparable MED from the same neighboring AS, eBGP, lower next-hop cost and deterministic router ID and neighbor address tie breaks. Reject unresolved paths even if their local preference is higher. Originate `networks` only while a local delivery path exists.
- Configure [AIGP](https://www.rfc-editor.org/rfc/rfc7311.html#section-3.3) per session. Default it off for ordinary eBGP, including private ASNs under one operator. Ignore and suppress the attribute on disabled sessions. For enabled sessions use the accumulated metric plus the cost to the next hop, count each hop once and follow RFC 7311 when only some paths carry AIGP. Use an administrative link cost by default. Optional telemetry uses smoothed data-slot RTT with hysteresis. A control-only probe never determines the cost of a data path.

#### Packet forwarding

Publish immutable IPv4 and IPv6 longest-prefix-match tables with an atomic snapshot and a reader generation cache. Keep retired link references valid until readers leave their generation. A lookup yields local host delivery, a resolved host gateway, an active peer or an explicit drop. For example, in a diamond `A–B–C` and `A–D–C`, disabling B's data slots invalidates its next hop and promotes the already learned path through D. A linear `A–B–C` network can only withdraw the failed path.

[`trim_and_extract_ips`](../../sdk/kerlico/ip_stack/ip_stack.cpp#L484) checks the IP length and returns a borrowed view. Verify the exact frame boundary, IPv4 checksum and ingress source policy separately. Accept a source only when it belongs to a prefix authorized by the neighbor's import policy and currently accepted from that neighbor. Include accepted alternate paths to allow asymmetric routing. Strict reverse-path checking is optional for symmetric topologies. Preserve source addresses. Never hand an unowned span to an asynchronous writer.

For a transit packet decrement IPv4 TTL or IPv6 Hop Limit once, update the IPv4 checksum per [RFC 1624](https://www.rfc-editor.org/rfc/rfc1624.html) and forward directly to the selected peer. Deliver host-bound packets without a second router decrement. When the hop count expires, return ICMP Time Exceeded. For a smaller egress MTU, send ICMPv6 Packet Too Big or IPv4 Fragmentation Needed when DF is set. Fragment eligible IPv4 traffic when DF is clear. Respect ICMP suppression and rate limits. Source errors from a configured, reachable address of the correct family. `routerId` alone grants no source address.

#### Host routes and shutdown

- With `tun.enabled = false`, transit uses no host routing socket or network administration privileges. `MemoryTunDevice` implements the same packet contract in memory. Require a local TUN for host delivery. A transit-only node cannot originate directly connected networks without a delivery path.
- On Linux use a nonblocking `IFF_TUN | IFF_NO_PI` device and `NETLINK_ROUTE`. On macOS use `utun` with a four-byte network-order address family prefix and `PF_ROUTE`. Configure the negotiated effective MTU and addresses before exposing host routes. Keep interface framing outside the IP packet.
- Install only selected overlay prefixes that resolve to peers. Preserve independent underlay paths for direct dial targets, landing endpoints, bootstrap DNS and external BGP peers, including after DNS refresh. Reserve these paths before installing any covering route. If the OS cannot keep an endpoint reachable outside the tunnel, decline the conflicting route. Never point a host-gateway route back into the TUN.
- Track routes by owner, table, prefix, interface, gateway and priority where supported. `RTPROT_BGP` is shared by other routers. Never sweep or overwrite routes on that tag alone. Check kernel acknowledgements, expose installation failures and reconcile only owned entries. On shutdown withdraw exports, fence callbacks, remove owned routes, stop streams and release the TUN. Preserve unrelated host routes on failure and restart.

### Server configuration

`Server B` (Shanghai transit hub) accepts a domestic single-connection `ipsec-tcp` link from `Server A` on TCP `4500` (using default `streams: 0`, `30 s` IKEv2 DPD and `60 s / 180 s` BGP timers, with zero domain names or cleartext certificates) and dials a cross-border `noise` link to `Server C` through an existing landing `site-c`. The `noise` public keys match the worked example; replace all key material and link IDs before deployment.

**Server B (domestic transit / hub)**

```json
{
  "links": {
    "from-beijing": {
      "protocol": "nitrogen",
      "mode": "listen",
      "listen": "0.0.0.0",
      "port": 4500,
      "settings": {
        "framing": "ipsec-tcp",
        "linkId": "11223344556677889900aabbccddeeff",
        "cipher": "aes-256-gcm",
        "pskFile": "/etc/kerlico/keys/bj-sh.psk",
        "localId": "10.2.0.1",
        "peerId": "10.1.0.1"
      }
    },
    "to-tokyo": {
      "protocol": "nitrogen",
      "mode": "dial",
      "address": "127.0.0.1",
      "port": 14500,
      "via": "landing:site-c",
      "streams": 4,
      "settings": {
        "framing": "noise",
        "linkId": "00112233445566778899aabbccddeeff",
        "privateKeyFile": "/etc/kerlico/keys/b.key",
        "peerPublicKey": "NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ=",
        "cipher": "chacha20-poly1305"
      }
    }
  },
  "bgp": {
    "asn": 65002,
    "routerId": "10.2.0.1",
    "tun": { "enabled": true, "addresses": ["10.2.0.1/32"], "mtu": 1360 },
    "networks": ["10.2.0.0/16"],
    "neighbors": [
      {
        "link": "from-beijing",
        "remoteAsn": 65001,
        "allowInPrefixes": ["10.1.0.0/16"],
        "allowOutPrefixes": ["10.2.0.0/16", "10.3.0.0/16"]
      },
      {
        "link": "to-tokyo",
        "remoteAsn": 65003,
        "allowInPrefixes": ["10.3.0.0/16"],
        "allowOutPrefixes": ["10.1.0.0/16", "10.2.0.0/16"]
      }
    ]
  }
}
```

**ShangMi `gm-ipsec-tcp` direct-key link (`TCP 4500`, single connection, encrypted dual-SM2 `IKE_AUTH`)**

```json
{
  "protocol": "nitrogen",
  "mode": "dial",
  "address": "203.0.113.20",
  "port": 4500,
  "settings": {
    "framing": "gm-ipsec-tcp",
    "linkId": "fedcba98765432100123456789abcdef",
    "cipher": "sm4-gcm",
    "localId": "10.1.0.1",
    "peerId": "10.2.0.1",
    "signKeyFile": "/etc/kerlico/keys/a-sm2-sign.key",
    "encKeyFile": "/etc/kerlico/keys/a-sm2-enc.key",
    "peerSignPublicKey": "<base64-sm2-sign-pub>",
    "peerEncPublicKey": "<base64-sm2-enc-pub>"
  }
}
```

Replacing `peerSignPublicKey` and `peerEncPublicKey` with `signCertFile`, `encCertFile` and `caFile` switches `gm-ipsec-tcp` to enterprise CA-issued `GM/T 0015` PEM certificates while keeping all certificates encrypted inside `IKE_AUTH`. For a link-only server set `inbounds` to an empty array as required by the [current parser](../../sdk/kerlico/server/config.cpp#L152). No link is created when `links` is absent.

#### `links.<name>`

| Key | Meaning and default |
|---|---|
| `protocol`, `mode`, `port` | Required registered link alias, `dial` or `listen`, and port in `1..65535` (conventionally `4500` for `ipsec-tcp` and `gm-ipsec-tcp`). |
| `address`, `listen`, `via` | A dialer requires `address` and may use `landing` or `landing:<name>`. A listener requires a literal `listen` address and rejects `via`. Bind each listening address and port to exactly one peer definition. |
| `streams`, `mtu` | Dedicated data-slot count or listener cap, range `0..16`. `0` multiplexes control and IP traffic onto one single TCP connection; `1..16` opens one control stream plus `streams` data streams. Default `0` for `ipsec-tcp` and `gm-ipsec-tcp`, `4` for `noise`. Maximum inner IP packet size defaults to `1,360` bytes, range `1,280..9,000`. Never exceed an attached TUN's MTU. |
| `probeIntervalMs`, `probeTimeoutMs`, `fastFailoverMs` | Defaults `1,000`, `3,000` and `1,500` ms on `noise`; `30,000`, `90,000` and `5,000` ms on `ipsec-tcp` and `gm-ipsec-tcp` (all liveness timers jittered by `±25%`, using empty IKEv2 `INFORMATIONAL` DPD on IPsec profiles and suppressed whenever authenticated RX arrived during the interval while `telemetryRouting` is `false`). Require a positive interval and a longer timeout. Control recovery grace may be zero and starts after failure detection. |
| `settings` | Opaque protocol-owned object. Each module validates its own settings during the configuration check. |

#### Nitrogen `settings`

| Key | Meaning and default |
|---|---|
| `framing`, `linkId` | `noise` by default, or explicitly `ipsec-tcp` or `gm-ipsec-tcp`. Reject `plain` and unknown profiles. A required `linkId` contains exactly 32 hexadecimal digits. |
| `privateKeyFile`, `peerPublicKey` | Required for `noise` (32-byte X25519 key pair and peer pin). Optional for `ipsec-tcp` when authenticating IKEv2 with pinned Ed25519 ([RFC 8420](https://www.rfc-editor.org/rfc/rfc8420.html)). |
| `pskFile` | Optional 32-byte random secret for `noise` (`IKpsk2`), and an explicit authentication option for `ipsec-tcp` and `gm-ipsec-tcp`. |
| `signCertFile`, `signKeyFile`, `encCertFile`, `encKeyFile`, `caFile` | PEM certificate credentials, transmitted only inside encrypted `IKE_AUTH`. `ipsec-tcp` X.509 authentication uses `signCertFile`, `signKeyFile` and `caFile`. `gm-ipsec-tcp` external-PKI mode requires all five files (`GM/T 0015` SM2 signing and encryption certificates with separated `KeyUsage`). |
| `peerSignPublicKey`, `peerEncPublicKey` | Base64 SM2 public-key pins (`33`-byte compressed or `65`-byte uncompressed on `sm2p256v1`) for `gm-ipsec-tcp`. With `signKeyFile` and `encKeyFile` (and without PEM certificate files), select direct-key mode with deterministic in-memory `GM/T 0015` dual-certificate synthesis; with `caFile`, add leaf-key pinning on top of CA validation. |
| `cipher`, `rekeySeconds` | `rekeySeconds` defaults to `3,600` across all profiles (in-band `CREATE_CHILD_SA` on IPsec profiles; stream replacement on `noise`). Default `cipher` is `chacha20-poly1305` on `noise` (`aes-256-gcm` explicit), `aes-256-gcm` on `ipsec-tcp` (`chacha20-poly1305` explicit), and `sm4-gcm` on `gm-ipsec-tcp` (`sm4-cbc` explicit). |
| `ikeDhGroup`, `gmTransforms` | `ikeDhGroup` applies only to `ipsec-tcp` (`p256` Group 19 by default, or `x25519` Group 31). Optional `gmTransforms` overrides private-use `GM/T 0022` Transform IDs (`encr`, `prf`, `integ`, `dh`) on `gm-ipsec-tcp`. |
| `localId`, `peerId` | Required reciprocal IKE identities for `ipsec-tcp` and `gm-ipsec-tcp`, carried exclusively inside encrypted `IKE_AUTH`. |

Raw secret and private-key files (`privateKeyFile`, `pskFile`, and direct-mode `signKeyFile` / `encKeyFile`) contain one canonical padded RFC 4648 Base64 value decoding to exactly 32 bytes with an optional final newline; certificate-mode files use standard PEM encoding. Only the service account or administrator may read secret key files. Read them from opened, permission-checked regular files. Reject all-zero secrets, self pins, identical signing and encryption SM2 keys, duplicate link IDs, unknown profile options, inline private material and conflicting credential sets. Missing files fail closed. Diagnostics identify the link and failed field without exposing values, secret paths, packet contents or key material.

#### `bgp`

| Key | Meaning and default |
|---|---|
| `asn`, `routerId` | A valid local ASN and unique nonzero IPv4-formatted BGP identifier. |
| `tun`, `networks` | TUN defaults to disabled. The object accepts `enabled`, optional `name`, `addresses` and `mtu`. Locally originated CIDRs default to none. |
| `neighbors` | One entry per `link`, with `remoteAsn`, `allowInPrefixes` and `allowOutPrefixes` required. Default `keepaliveSec` is `3` (`holdTimeSec: 9`) on multi-stream `noise`, and standard RFC 4271 `60` (`holdTimeSec: 180`) on `ipsec-tcp`, `gm-ipsec-tcp` or any link with `streams == 0`. |
| `listen`, `externalNeighbors` | External TCP peering is disabled by default. Configure an explicit bind address for passive sessions. External peers use `address`, `port` (179), `passive` (false) and the same ASN and policy fields. Default timers are 60 and 180 seconds. |
| Neighbor policy | `maxPrefixes` defaults to 2,000 per family. `localPref` defaults to 100. `routeReflectorClient`, `aigp`, `telemetryRouting` and `strictRpf` default to false. `linkCostUs` defaults to 1,000. Require `aigp` for telemetry. Optional `nextHopV4` and `nextHopV6` supply numbered local next hops. |

### SDK and repository responsibilities

| Owner | Contract |
|---|---|
| [`sdk/kerlico/module`](../../sdk/kerlico/module/module.hpp) | Append optional `validate_link` and `make_link` callbacks to `ProtocolModule`. `LinkSpec` carries the common fields, opaque settings and a cancellable `LinkDialFn`. Existing inbound and landing factories retain their behavior. |
| [`sdk/kerlico/server`](../../sdk/kerlico/server/server.cpp#L217) | `Server::check_config` validates aliases, references, prefix policies and the module's pure link validator before any factory runs. Startup installs landings before opening links. The server owns links and joins their workers after stopping routing callbacks. |
| [`sdk/kerlico/outbound`](../../sdk/kerlico/outbound/outbound.hpp#L125) | Own direct dials and `dial_landing_stream`. Only an administrator's explicit link `via` may send a configured private destination through a landing. Preserve node-level private-IP handling, `landingAccess`, recursion protection, ordered failover and redaction. |
| `sdk/kerlico/bgp` | Own `BgpEngine`, `FibSnapshot`, `FibRouter`, `TunDevice` and `KernelRouteSync`. Consume `PeerLink` through its duplex `BgpByteChannel`, packet sink, bounded send operation, metrics and link-state events. Keep protocol identifiers out of the SDK. |
| `kerlico/nitrogen` | Own the three wire profiles (`noise`, `ipsec-tcp`, `gm-ipsec-tcp`), shared user-space IKEv2 (`RFC 7296`, `RFC 7383`, `RFC 9329`, `GM/T 0022-2023`) and direct tunnel-mode ESP engine, `GM/T 0015` dual-certificate validation and synthesis, session continuity, slot scheduling, RFC 7296 §2.4 DPD liveness and key retirement. Vendor a minimal pure-C99 ShangMi crypto/X.509 subset of Apache-2.0 GmSSL 3 (`sm2`, `sm3`, `sm4`, `gcm`, `x509`) privately under `third_party/gmssl` (`docs/standards.md` §1.3), compiled with `-fvisibility=hidden` and isolated headers so zero symbols collide with `sdk/third_party/boringssl`. Expose the module through `src/module.cpp` and `kerlico_add_protocol`. The main repository pins `protocols/nitrogen` and exposes `KERLICO_WITH_NITROGEN`. |

Resolve a landing policy in its configured order and pin the selected endpoint for all slots of one session. A replacement stream uses that same endpoint. If it becomes unavailable, abandon the session before choosing another endpoint. A new endpoint always performs a fresh peer handshake. Neither BGP nor IP data is replayed to another endpoint.

Direct sockets can transfer exclusive descriptor ownership to a `kqueue` or `epoll` reactor. A landing exposes the [`InboundStream` contract](../../sdk/kerlico/outbound/outbound.hpp#L51) and may block or accept short writes. Use bounded workers, per-stream queues and cancellable reads for those streams. Keep encryption state on the stream owner. Report logical packet counts, queue drops, rebinds and health transitions separately from outer transport bytes. Never expose credentials through counters or the management API.

## Steps

- [x] Extend `sdk/kerlico/module` (`PeerLink`, `BgpByteChannel`, `LinkSpec`, `validate_link`, `make_link`) and `sdk/kerlico/outbound` (`dial_landing_stream`) — `kerlico/kerlico` — SDK unit tests and standalone builds of all existing protocols pass unchanged
- [x] Implement `kerlico/nitrogen` with native `noise` (verified against the worked wire vector), `ipsec-tcp` (`RFC 9329` IKEv2 + direct tunnel-mode ESP) and `gm-ipsec-tcp` (`GM/T 0022-2023` with external PEM and direct-key dual-SM2 modes, encrypted `IKE_AUTH` `SKF` fragmentation, in-band `CREATE_CHILD_SA` rekeying and RFC 7296 §2.4 `INFORMATIONAL` DPD) — `kerlico/nitrogen` — standalone `ctest`, `ASan+UBSan`, `TSan`, `/usr/bin/leaks`, and `GM/T 0022` / `RFC 9329` wire tests pass
- [x] Implement `sdk/kerlico/bgp` (`BgpEngine`, `FibSnapshot`, `FibRouter`, `TunDevice`, `KernelRouteSync`) — `kerlico/kerlico` — MP-BGP capability/FSM/policy unit tests, user-space transit TTL/ICMP tests and route-ownership reconciliation tests pass
- [x] Wire `links` and `bgp` into `sdk/kerlico/server`, pin `protocols/nitrogen` (`KERLICO_WITH_NITROGEN`), run hybrid 3-node E2E (`gm-ipsec-tcp` / `ipsec-tcp` single-connection `TCP 4500` domestic hop + `noise` via `vless` landing hop) and update `docs/architecture.md` and `docs/adr/0002-layered-bgp-and-link-modules.md` — `kerlico/kerlico` — assembled `Release` `48/48`, `ASan+UBSan` `48/48`, `TSan` `48/48`, `/usr/bin/leaks` `0` leaks, and standalone builds across all 9 protocols pass

## Verification

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error

for p in socks shadowsocks anytls mieru hysteria2 vless wireguard openvpn nitrogen; do
  cmake -S "../$p" -B "build-$p" -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD"
  cmake --build "build-$p" -j8
  ctest --test-dir "build-$p" --output-on-failure --no-tests=error
done
```

Run `ASan+UBSan`, `TSan`, macOS `/usr/bin/leaks --atExit` (zero leaks and pre/post-`stop()` descriptor parity), and Zig Linux `x86_64-linux-gnu.2.28` / `aarch64-linux-gnu.2.28` builds across both `kerlico/nitrogen` and assembled `kerlico/kerlico` (confirming zero BoringSSL/GmSSL symbol collisions in the static `kerlico-server` link).

## Outcome

Implemented `PeerLink` and `BgpByteChannel` in `sdk/kerlico/module`, `RawTcpStream` / `dial_direct_tcp_stream` / `dial_landing_stream` in `sdk/kerlico/outbound`, the protocol-agnostic MP-BGP speaker, lock-free `FibSnapshot` / `FibRouter`, `TunDevice` and `KernelRouteSync` in `sdk/kerlico/bgp`, server `links` and `bgp` wiring in `sdk/kerlico/server`, and the `kerlico/nitrogen` repository (`e8dd7ca`, pinned at `protocols/nitrogen`) supporting `noise`, `ipsec-tcp` (`RFC 9329`) and `gm-ipsec-tcp` (`GM/T 0022-2023`). Verified with `48/48` assembled `ctest` across `Release`, `ASan+UBSan`, and `TSan`, `/usr/bin/leaks` (`0` leaks), and standalone builds + `-t -c` checks across all nine protocol repositories.
