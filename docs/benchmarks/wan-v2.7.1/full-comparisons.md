# First complete four-rate comparisons

The [primary ledger](paired.csv) retains the first eligible window at each target and direction, including eligible windows from shorter attempts. This page independently selects the first complete four-rate session (R4) on each side. It never replaces a primary value. The rule uses attempt order only. It was fixed for this analysis after initial observations were available.

For each client region, workload and implementation, scan primary attempts in ascending attempt number. Record the first R4 even if it stopped during setup. Select the first R4 with 12 probes, two warm-ups, eight steady windows in the same session, matching receipts and zero status throughout, including both exits. Preserve all earlier and later outcomes in the [R4 attempt history](full-attempts.csv). See the [Kerlico ledger](attempts.csv) and [upstream ledger](upstream-attempts.csv) for shorter attempts and reasons. A skipped attempt has no implied throughput. Missing or interrupted pairs supply no rows to the full-session comparison.

The [eight-window records](full-windows.csv) include the selected and primary attempt numbers. On-time counts include frame headers. Late bytes arrived after the scheduled second. Unsubmitted bytes were never sent. Delivery divides total received bytes by submitted bytes. All rates are in Mbit/s. Matched schedules cannot isolate the effect of test adapters.

## Upstream client and server

### JP-C shadowsocks.aes-128-gcm.tcp

Kerlico first requested R4 on attempt 1 (skipped). The selected session is attempt 2. Upstream first requested R4 on attempt 6 (complete). The selected session is attempt 6.

| Target | Direction | Kerlico on time B | Mbit/s | Unsubmitted B | Late B | Delivery % | Upstream on time B | Mbit/s | Unsubmitted B | Late B | Delivery % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 4375000 | 35.000000 | 0 | 0 | 100.000 | 4325376 | 34.603008 | 0 | 49624 | 100.000 |
| 35 | down | 4375000 | 35.000000 | 0 | 0 | 100.000 | 4325376 | 34.603008 | 0 | 49624 | 100.000 |
| 105 | up | 13125000 | 105.000000 | 0 | 0 | 100.000 | 13107200 | 104.857600 | 0 | 17800 | 100.000 |
| 105 | down | 13125000 | 105.000000 | 0 | 0 | 100.000 | 13041664 | 104.333312 | 0 | 83336 | 100.000 |
| 525 | up | 64454656 | 515.637248 | 1170344 | 0 | 100.000 | 65142784 | 521.142272 | 416680 | 65536 | 100.000 |
| 525 | down | 65503232 | 524.025856 | 121768 | 0 | 100.000 | 65536000 | 524.288000 | 0 | 89000 | 100.000 |
| 955 | up | 118489088 | 947.912704 | 853144 | 32768 | 100.000 | 118751232 | 950.009856 | 591000 | 32768 | 100.000 |
| 955 | down | 115867648 | 926.941184 | 1803416 | 1703936 | 100.000 | 113934336 | 911.474688 | 1176 | 5439488 | 100.000 |

### JP-C shadowsocks.aes-256-gcm.tcp

Kerlico first requested R4 on attempt 1 (complete). The selected session is attempt 1. Upstream first requested R4 on attempt 1 (skipped). The selected session is attempt 2.

| Target | Direction | Kerlico on time B | Mbit/s | Unsubmitted B | Late B | Delivery % | Upstream on time B | Mbit/s | Unsubmitted B | Late B | Delivery % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 4375000 | 35.000000 | 0 | 0 | 100.000 | 4325376 | 34.603008 | 16856 | 32768 | 100.000 |
| 35 | down | 4375000 | 35.000000 | 0 | 0 | 100.000 | 4325376 | 34.603008 | 0 | 49624 | 100.000 |
| 105 | up | 13125000 | 105.000000 | 0 | 0 | 100.000 | 13041664 | 104.333312 | 50568 | 32768 | 100.000 |
| 105 | down | 13125000 | 105.000000 | 0 | 0 | 100.000 | 13041664 | 104.333312 | 0 | 83336 | 100.000 |
| 525 | up | 65470464 | 523.763712 | 154536 | 0 | 100.000 | 65601536 | 524.812288 | 0 | 23464 | 100.000 |
| 525 | down | 65625000 | 525.000000 | 0 | 0 | 100.000 | 65601536 | 524.812288 | 0 | 23464 | 100.000 |
| 955 | up | 119373824 | 954.990592 | 1176 | 0 | 100.000 | 118489088 | 947.912704 | 853144 | 32768 | 100.000 |
| 955 | down | 117342208 | 938.737664 | 197784 | 1835008 | 100.000 | 113770496 | 910.163968 | 1176 | 5603328 | 100.000 |

## Common test client

No complete pair in this snapshot.

## Different parameters or adapters

No complete pair in this snapshot.

## Self-tests and references

The [local controls](native.md) and [alternate Mieru tests](alternate.md) remain separate. A self-test or reference has no upstream pair. Secondary framing tests cannot supply a primary result.

## First R4 interruptions

These initial outcomes remain visible even if a later session succeeded. Clean steps include both warm-ups.

| Region | Case | Implementation | First R4 | Outcome | Clean steps | First complete R4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| eu | wireguard.ikpsk2.tcp | upstream | 3 | interrupted | 0 | — |
| jp | anytls.shadowtls-v1-uot-v1.udp | kerlico | 1 | skipped | 0 | — |
| jp | anytls.shadowtls-v1-uot-v2-connect.udp | kerlico | 1 | skipped | 0 | — |
| jp | anytls.shadowtls-v1-uot-v2-nonconnect.udp | kerlico | 1 | skipped | 0 | 2 |
| jp | anytls.shadowtls-v2-uot-v2-connect.udp | kerlico | 1 | unconfirmed | 10 | — |
| jp | anytls.tls-uot-v1.udp | kerlico | 1 | skipped | 0 | 2 |
| jp | hysteria2.quic-none.tcp | upstream | 2 | skipped | 0 | — |
| jp | hysteria2.quic-none.udp | kerlico | 1 | interrupted | 6 | — |
| jp | hysteria2.quic-none.udp | upstream | 1 | skipped | 0 | — |
| jp | hysteria2.quic-salamander.tcp | upstream | 1 | interrupted | 4 | — |
| jp | hysteria2.quic-salamander.udp | kerlico | 1 | interrupted | 6 | — |
| jp | mieru.v3-tcp.tcp | kerlico | 1 | interrupted | 1 | — |
| jp | mieru.v3-tcp.udp | kerlico | 1 | skipped | 0 | — |
| jp | mieru.v3-udp.tcp | kerlico | 1 | skipped | 0 | — |
| jp | mieru.v3-udp.udp | kerlico | 1 | skipped | 0 | — |
| jp | openvpn.aes-128-gcm-prf.udp | kerlico | 1 | interrupted | 7 | — |
| jp | openvpn.aes-128-gcm-tls-ekm.tcp | kerlico | 1 | interrupted | 8 | — |
| jp | openvpn.aes-256-gcm-tls-ekm.tcp | kerlico | 1 | interrupted | 5 | 2 |
| jp | openvpn.aes-256-gcm-tls-ekm.udp | kerlico | 1 | unconfirmed | 10 | — |
| jp | openvpn.chacha20-poly1305-tls-ekm.tcp | kerlico | 1 | skipped | 0 | 2 |
| jp | shadowsocks.2022-blake3-aes-128-gcm-eih.udp | kerlico | 1 | skipped | 0 | — |
| jp | shadowsocks.2022-blake3-aes-128-gcm.tcp | kerlico | 2 | interrupted | 7 | 3 |
| jp | shadowsocks.2022-blake3-aes-128-gcm.tcp | upstream | 1 | interrupted | 0 | — |
| jp | shadowsocks.2022-blake3-aes-128-gcm.udp | kerlico | 1 | interrupted | 7 | — |
| jp | shadowsocks.2022-blake3-aes-256-gcm-eih.udp | kerlico | 1 | interrupted | 7 | — |
| jp | shadowsocks.2022-blake3-aes-256-gcm.udp | kerlico | 1 | interrupted | 7 | — |
| jp | shadowsocks.2022-blake3-chacha20-poly1305.udp | kerlico | 1 | interrupted | 7 | — |
| jp | shadowsocks.aes-128-gcm.tcp | kerlico | 1 | skipped | 0 | 2 |
| jp | shadowsocks.aes-128-gcm.udp | kerlico | 1 | interrupted | 7 | — |
| jp | shadowsocks.aes-128-gcm.udp | upstream | 3 | skipped | 0 | — |
| jp | shadowsocks.aes-256-gcm.tcp | upstream | 1 | skipped | 0 | 2 |
| jp | shadowsocks.aes-256-gcm.udp | kerlico | 1 | interrupted | 7 | — |
| jp | shadowsocks.chacha20-ietf-poly1305.tcp | upstream | 1 | skipped | 0 | — |
| jp | shadowsocks.chacha20-ietf-poly1305.udp | kerlico | 1 | interrupted | 7 | — |
| jp | socks.noauth.udp | kerlico | 1 | interrupted | 7 | — |
| jp | socks.password.udp | kerlico | 1 | interrupted | 7 | — |
| jp | vless.vision-direct-udp.udp | kerlico | 1 | skipped | 0 | 3 |
| jp | vless.vision-inner-tls.tcp | kerlico | 1 | skipped | 0 | 2 |
| jp | vless.vision.tcp | kerlico | 1 | skipped | 0 | 2 |
| jp | vless.xhttp-packet-up-mux.tcp | kerlico | 1 | skipped | 0 | — |
| jp | vless.xhttp-packet-up-mux.udp | kerlico | 1 | interrupted | 0 | — |
| jp | vless.xhttp-packet-up.udp | kerlico | 1 | interrupted | 0 | — |
| jp | vless.xhttp-stream-one-mux.tcp | kerlico | 1 | skipped | 0 | 4 |
| jp | vless.xhttp-stream-one-mux.udp | kerlico | 1 | interrupted | 7 | — |
| jp | vless.xhttp-stream-one.udp | kerlico | 1 | interrupted | 7 | — |
| jp | wireguard.ikpsk2-psk.tcp | kerlico | 1 | interrupted | 3 | — |
| jp | wireguard.ikpsk2-psk.udp | kerlico | 1 | interrupted | 9 | — |
| jp | wireguard.ikpsk2.tcp | kerlico | 1 | interrupted | 7 | — |
| jp | wireguard.ikpsk2.tcp | upstream | 3 | interrupted | 0 | — |
| jp | wireguard.ikpsk2.udp | kerlico | 1 | interrupted | 7 | — |
