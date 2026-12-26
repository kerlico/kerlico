# First complete four-rate comparisons

The [primary ledger](paired.csv) retains the first eligible window at each target and direction, including eligible windows from shorter attempts. This page independently selects the first complete four-rate session (R4) on each side. It never replaces a primary value. The rule uses attempt order only. It was fixed for this analysis after initial observations were available.

For each client region, workload and implementation, scan primary attempts in ascending attempt number. Record the first R4 even if it stopped during setup. Select the first R4 with 12 probes, two warm-ups, eight steady windows in the same session, matching receipts and zero status throughout, including both exits. Preserve all earlier and later outcomes in the [R4 attempt history](full-attempts.csv). See the [Kerlico ledger](attempts.csv) and [upstream ledger](upstream-attempts.csv) for shorter attempts and reasons. A skipped attempt has no implied throughput. Missing or interrupted pairs supply no rows to the full-session comparison.

The [eight-window records](full-windows.csv) include the selected and primary attempt numbers. On-time counts include frame headers. Late bytes arrived after the scheduled second. Unsubmitted bytes were never sent. Delivery divides total received bytes by submitted bytes. All rates are in Mbit/s. Matched schedules cannot isolate the effect of test adapters.

## Upstream client and server

### EU-C shadowsocks.aes-128-gcm.tcp

Kerlico first requested R4 on attempt 6 (skipped). The selected session is attempt 7. Upstream first requested R4 on attempt 3 (complete). The selected session is attempt 3.

| Target | Direction | Kerlico on time B | Mbit/s | Unsubmitted B | Late B | Delivery % | Upstream on time B | Mbit/s | Unsubmitted B | Late B | Delivery % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 2293760 | 18.350080 | 1884632 | 196608 | 100.000 | 2457600 | 19.660800 | 1917400 | 0 | 100.000 |
| 35 | down | 4375000 | 35.000000 | 0 | 0 | 100.000 | 4375000 | 35.000000 | 0 | 0 | 100.000 |
| 105 | up | 12386304 | 99.090432 | 738696 | 0 | 100.000 | 12288000 | 98.304000 | 837000 | 0 | 100.000 |
| 105 | down | 13125000 | 105.000000 | 0 | 0 | 100.000 | 13074432 | 104.595456 | 0 | 50568 | 100.000 |
| 525 | up | 58097664 | 464.781312 | 7527336 | 0 | 100.000 | 58163200 | 465.305600 | 7461800 | 0 | 100.000 |
| 525 | down | 56098816 | 448.790528 | 8215464 | 1310720 | 100.000 | 53870592 | 430.964736 | 0 | 11754408 | 100.000 |
| 955 | up | 107085824 | 856.686592 | 4588696 | 7700480 | 100.000 | 106758144 | 854.065152 | 5211288 | 7405568 | 100.000 |
| 955 | down | 71892992 | 575.143936 | 43451544 | 4030464 | 100.000 | 68845568 | 550.764544 | 1868952 | 48660480 | 100.000 |

### EU-C shadowsocks.aes-256-gcm.tcp

Kerlico first requested R4 on attempt 2 (skipped). The selected session is attempt 3. Upstream first requested R4 on attempt 3 (complete). The selected session is attempt 3.

| Target | Direction | Kerlico on time B | Mbit/s | Unsubmitted B | Late B | Delivery % | Upstream on time B | Mbit/s | Unsubmitted B | Late B | Delivery % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 2621440 | 20.971520 | 1688024 | 65536 | 100.000 | 2719744 | 21.757952 | 1655256 | 0 | 100.000 |
| 35 | down | 4375000 | 35.000000 | 0 | 0 | 100.000 | 4375000 | 35.000000 | 0 | 0 | 100.000 |
| 105 | up | 12419072 | 99.352576 | 705928 | 0 | 100.000 | 12386304 | 99.090432 | 673160 | 65536 | 100.000 |
| 105 | down | 13125000 | 105.000000 | 0 | 0 | 100.000 | 13041664 | 104.333312 | 0 | 83336 | 100.000 |
| 525 | up | 58949632 | 471.597056 | 6675368 | 0 | 100.000 | 58818560 | 470.548480 | 6806440 | 0 | 100.000 |
| 525 | down | 60489728 | 483.917824 | 5135272 | 0 | 100.000 | 57606144 | 460.849152 | 0 | 8018856 | 100.000 |
| 955 | up | 107479040 | 859.832320 | 3179672 | 8716288 | 100.000 | 116031488 | 928.251904 | 33944 | 3309568 | 100.000 |
| 955 | down | 74743808 | 597.950464 | 39257240 | 5373952 | 100.000 | 73957376 | 591.659008 | 8455320 | 36962304 | 100.000 |

### EU-C shadowsocks.chacha20-ietf-poly1305.tcp

Kerlico first requested R4 on attempt 2 (complete). The selected session is attempt 2. Upstream first requested R4 on attempt 2 (complete). The selected session is attempt 2.

| Target | Direction | Kerlico on time B | Mbit/s | Unsubmitted B | Late B | Delivery % | Upstream on time B | Mbit/s | Unsubmitted B | Late B | Delivery % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 2490368 | 19.922944 | 1753560 | 131072 | 100.000 | 2555904 | 20.447232 | 1786328 | 32768 | 100.000 |
| 35 | down | 4375000 | 35.000000 | 0 | 0 | 100.000 | 4375000 | 35.000000 | 0 | 0 | 100.000 |
| 105 | up | 12419072 | 99.352576 | 705928 | 0 | 100.000 | 12288000 | 98.304000 | 771464 | 65536 | 100.000 |
| 105 | down | 13125000 | 105.000000 | 0 | 0 | 100.000 | 13125000 | 105.000000 | 0 | 0 | 100.000 |
| 525 | up | 58818560 | 470.548480 | 6806440 | 0 | 100.000 | 56492032 | 451.936256 | 8018856 | 1114112 | 100.000 |
| 525 | down | 59801600 | 478.412800 | 5823400 | 0 | 100.000 | 55214080 | 441.712640 | 0 | 10410920 | 100.000 |
| 955 | up | 110919680 | 887.357440 | 820376 | 7634944 | 100.000 | 105578496 | 844.627968 | 6718616 | 7077888 | 100.000 |
| 955 | down | 73564160 | 588.513280 | 42402968 | 3407872 | 100.000 | 70713344 | 565.706752 | 5047448 | 43614208 | 100.000 |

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

### EU-C hysteria2.quic-none.tcp

Both sessions use the same upstream client for a TCP application stream over QUIC. The Kerlico server defaults to BBRv3 with the medium loss setting. The upstream server defaults to standard BBR. The congestion control settings differ, so these observations cannot establish a server ranking. Kerlico first requested R4 on attempt 3 (complete). The selected session is attempt 3. Upstream first requested R4 on attempt 4 (complete). The selected session is attempt 4.

| Target | Direction | Kerlico on time B | Mbit/s | Unsubmitted B | Late B | Delivery % | Upstream on time B | Mbit/s | Unsubmitted B | Late B | Delivery % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 1146880 | 9.175040 | 3097048 | 131072 | 100.000 | 2326528 | 18.612224 | 1982936 | 65536 | 100.000 |
| 35 | down | 4375000 | 35.000000 | 0 | 0 | 100.000 | 4375000 | 35.000000 | 0 | 0 | 100.000 |
| 105 | up | 1277952 | 10.223616 | 11683208 | 163840 | 100.000 | 10027008 | 80.216064 | 3097992 | 0 | 100.000 |
| 105 | down | 13125000 | 105.000000 | 0 | 0 | 100.000 | 13125000 | 105.000000 | 0 | 0 | 100.000 |
| 525 | up | 1245184 | 9.961472 | 64183208 | 196608 | 100.000 | 7077888 | 56.623104 | 58383272 | 163840 | 100.000 |
| 525 | down | 26607616 | 212.860928 | 36494248 | 2523136 | 100.000 | 27754496 | 222.035968 | 23124904 | 14745600 | 100.000 |
| 955 | up | 1245184 | 9.961472 | 117933208 | 196608 | 100.000 | 11075584 | 88.604672 | 108168344 | 131072 | 100.000 |
| 955 | down | 27754496 | 222.035968 | 89752728 | 1867776 | 100.000 | 19922944 | 159.383552 | 83690648 | 15761408 | 100.000 |

## Self-tests and references

The [local controls](native.md) and [alternate Mieru tests](alternate.md) remain separate. A self-test or reference has no upstream pair. Secondary framing tests cannot supply a primary result.

## First R4 interruptions

These initial outcomes remain visible even if a later session succeeded. Clean steps include both warm-ups.

| Region | Case | Implementation | First R4 | Outcome | Clean steps | First complete R4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| eu | hysteria2.quic-salamander.tcp | kerlico | 2 | unconfirmed | 10 | — |
| eu | shadowsocks.2022-blake3-aes-256-gcm.tcp | upstream | 2 | interrupted | 9 | — |
| eu | shadowsocks.2022-blake3-chacha20-poly1305.tcp | kerlico | 1 | interrupted | 9 | — |
| eu | shadowsocks.aes-128-gcm.tcp | kerlico | 6 | skipped | 0 | 7 |
| eu | shadowsocks.aes-128-gcm.udp | kerlico | 6 | interrupted | 6 | — |
| eu | shadowsocks.aes-256-gcm.tcp | kerlico | 2 | skipped | 0 | 3 |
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
