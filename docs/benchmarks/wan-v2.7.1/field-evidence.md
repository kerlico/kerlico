# European session evidence

The files below contain **149 attempts**. Each row in a file describes one attempt. The first file includes the 73 [primary field records](european-field.jsonl) and 23 [separate client attempts](separate-field.jsonl). The [separate OpenVPN TCP series](separate-openvpn.jsonl) has its own numbering. These are additional readings for the same attempts. The two sets of readings overlap the corresponding original ledgers. Each additional UDP file describes a separate series.

| File | Records | Passed | Skipped | Other stops | Final check failed | VM series |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [field-europe](field-europe.jsonl) | 96 | 54 | 15 | 27 | 2 | 22 |
| [field-openvpn-tcp](field-openvpn-tcp.jsonl) | 14 | 12 | 1 | 1 | 0 | 0 |
| [field-association-gated](field-association-gated.jsonl) | 13 | 9 | 1 | 3 | 0 | 13 |
| [field-vless-udp](field-vless-udp.jsonl) | 2 | 0 | 1 | 1 | 0 | 2 |
| [field-openvpn-udp](field-openvpn-udp.jsonl) | 13 | 12 | 1 | 0 | 0 | 13 |
| [field-native-udp](field-native-udp.jsonl) | 3 | 1 | 2 | 0 | 0 | 3 |
| [field-classic-udp](field-classic-udp.jsonl) | 8 | 8 | 0 | 0 | 0 | 8 |

The file, driver, case, implementation, level and attempt identify a record. Compare results only within a matching client build, application, carrier, level and transport configuration. The arm names describe the test design. Counts in this table include failed attempts. Only the primary field ledger contributes European rates to the [two-route totals](overview.md).

## Interrupted and skipped attempts

The [stop ledger](field-stops.csv) lists every European field attempt in these files whose original outcome was unsuccessful. The [step ledger](field-stop-steps.csv) lists their requested warm-ups and steady windows separately. R0 has no transfer steps. A step with one event counts as seen. A blank means the corresponding reading was unavailable. A requested target alone cannot establish that the transfer started.

An acknowledgment reports total delivery without splitting bytes by arrival time. Only the receiver’s interval counts and drain bytes provide that split. The sender’s body count excludes frame headers. A receiver event alone can show partial data without a final receipt. Neither ledger selects rates or changes the original result.

In the gated AnyTLS UoT v2 connect test, Kerlico attempt 2 completed twelve probes and stopped during the upload warm-up. The sender reported status 13 (UDP gap limit) after submitting 1,093,200 bytes in 911 frames. The receipt reported 576,000 bytes delivered and 431 frames missing. Another 550 planned bytes were never submitted. The 1,056,760 body bytes counted by the sender cannot establish on-time reception. The receiver event and association summary are absent. On-time and late receive counts are unknown. No steady window was recorded.

The first ShadowTLS v3 UoT v1 reference attempt stopped before the application started. During the last 1,001 ms preparation interval, server memory pressure reached 1.313%. No probe, association summary or steady window was recorded. The final check passed. The separate end-of-run flag was false. The skip gives no evidence about protocol support.

In the [gated association records](field-association-gated.jsonl), the sender in each of rows 7 and 12 received one valid acknowledgment for the entire upload warm-up. The receivers reported 480 of 911 data frames for AnyTLS and 441 of 910 for AnyTLS over ShadowTLS v3. Both attempts returned status 13 because more than 5% of submitted data frames were missing. Neither record contains the receiver timing needed to separate on-time and late bytes. The measurements cannot establish where or why frames went missing. Neither attempt reached a steady window.

In row 13, the upstream AnyTLS UoT v2 connect attempt completed twelve probes. The sender submitted all 1,093,750 bytes in 912 frames. Its single upload warm-up acknowledgment covered 413 frames and 494,950 bytes. That total includes 412 full frames and the final 550-byte frame. The other 499 full frames were missing. Status 13 ended the test before steady traffic. There was no receiver time breakdown or association summary.

A separate macOS loopback experiment paused the client after its first UDP read. With 0, 65 or 130 ms of added delay, all three paths acknowledged all 912 frames. With 260 ms of added delay, each reported 640 of 912 and status 13. The client had already missed 272 frames at the read boundary before UoT encoding. The three field attempts in rows 7, 12 and 13 lack these intermediate readings. The local experiment cannot establish a stall in the field, locate those losses or measure IP packet loss on the route.

## Separate AnyTLS and Mieru TCP results

In the [European records](field-europe.jsonl), AnyTLS TLS attempt 8 against Kerlico completed twelve probes, two warm-ups and eight steady windows at R4. Both endpoints returned status zero for every transfer and exited cleanly. All submitted bytes arrived. Each rate uses the receiver's on-time bytes in the scheduled second. Late bytes arrived after that second. Unsubmitted bytes never entered the connection. The bilateral client build has its own [rate coverage](coverage.md#separate-field-rate-coverage) and adds no primary positions.

| Target Mbit/s | Direction | On time B | On time Mbit/s | Late B | Delivered B | Unsubmitted B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 35 | up | 2,097,152 | 16.777216 | 884,736 | 2,981,888 | 1,393,112 |
| 35 | down | 4,375,000 | 35.000000 | 0 | 4,375,000 | 0 |
| 105 | up | 10,551,296 | 84.410368 | 786,432 | 11,337,728 | 1,787,272 |
| 105 | down | 13,125,000 | 105.000000 | 0 | 13,125,000 | 0 |
| 525 | up | 39,649,280 | 317.194240 | 3,768,320 | 43,417,600 | 22,207,400 |
| 525 | down | 54,460,416 | 435.683328 | 3,833,856 | 58,294,272 | 7,330,728 |
| 955 | up | 48,529,408 | 388.235264 | 6,094,848 | 54,624,256 | 64,750,744 |
| 955 | down | 70,189,056 | 561.512448 | 5,406,720 | 75,595,776 | 43,779,224 |
| Steady | both | 242,976,608 | — | 20,774,912 | 263,751,520 | 141,248,480 |
| With warm-ups | both | 243,107,680 | — | 22,261,878 | 265,369,558 | 141,817,942 |

Mieru TCP attempt 5 against Kerlico stopped after eight of twelve R1 probes. The client reported a driver exit and probe status 2. The server reported a background CPU stop. Its last three estimates were 14.1%, 50.4% and 50.5% over 1,003, 1,009 and 1,010 ms respectively. The server and client returned 1 and 2. The final checks passed. Neither endpoint reported a transfer window. The readings cannot establish which event came first or why the driver exited.

## WireGuard and Mieru interruptions

In row 94 of the [European records](field-europe.jsonl), the Kerlico WireGuard PSK TCP attempt completed twelve probes and both warm-ups. The first steady upload stopped with sender status 4 and receiver status 8. The sender counted 1,310,720 bytes. The receiver counted 1,015,808 bytes in complete frames, including 753,664 within the scheduled second and 262,144 later. It also recorded 20,400 bytes of a partial frame. Neither side confirmed the submission or delivery totals. The download never started. The failed session supplied no rate.

Three later checks stopped before the application started. Row 95 reports a memory pressure stop for upstream WireGuard PSK TCP, with 1.5% in the last interval. Row 96 reports a CPU stop for Kerlico Mieru TCP over UDP. The final interval had 47.1% CPU idle time and no background CPU estimate. In the first [native UDP record](field-native-udp.jsonl), the client reported a network check during preparation for Kerlico WireGuard and the server reported stream end. All three attempts remained skipped. Their final checks passed, while the separate end-of-run flags were false. None supplied a probe or a rate.

## Client and server configurations

| Protocol | Driver | Client release | Implementation | Server release | Arm | Carrier | Records | Passed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AnyTLS | win-eu-gated-native-b16c9793 | v0.0.13 | upstream | v0.0.13 | dual | tcp_gate | 4 | 3 |
| AnyTLS | win-eu-gated-native-b16c9793 | v0.0.13 | kerlico | v2.7.1 | dual | tcp_gate | 4 | 3 |
| AnyTLS | win-eu-gated-shadow-2d24a32a | anytls-go v0.0.13 + sing-shadowtls v0.2.1 | kerlico | Kerlico v2.7.1 | reference | tcp_gate | 5 | 3 |
| AnyTLS | win-eu-drain-v1 | v0.0.13 | kerlico | v2.7.1 | dual | tcp_gate | 1 | 0 |
| AnyTLS | win-eu-fin-arms-03647b77 | v0.0.13 | upstream | v0.0.13 | dual | tcp_gate | 2 | 1 |
| AnyTLS | win-eu-fin-arms-03647b77 | v0.0.13 | kerlico | v2.7.1 | dual | tcp_gate | 3 | 3 |
| AnyTLS | win-eu-fin-shadow-5f121f50 | anytls-go v0.0.13 + sing-shadowtls v0.2.1 | kerlico | Kerlico v2.7.1 | reference | tcp_gate | 6 | 4 |
| AnyTLS | win-eu-fin-v1 | v0.0.13 | kerlico | v2.7.1 | dual | tcp_gate | 4 | 1 |
| Hysteria 2 | win-eu-drain-v1 | app/v2.14.1 | upstream | app/v2.14.1 | dual | v3 | 5 | 4 |
| Hysteria 2 | win-eu-drain-v1 | app/v2.14.1 | kerlico | v2.7.1 | dual | v3 | 5 | 4 |
| Mieru | win-eu-drain-v1 | v3.41.0 | kerlico | v2.7.1 | dual | tcp_gate | 1 | 0 |
| Mieru | win-eu-drain-v1 | v3.41.0 | kerlico | v2.7.1 | dual | v3 | 1 | 0 |
| Mieru | win-eu-fin-arms-03647b77 | v3.41.0 | kerlico | v2.7.1 | dual | tcp_gate | 2 | 1 |
| Mieru | win-eu-fin-arms-03647b77 | v3.41.0 | upstream | v3.41.0 | dual | tcp_gate | 2 | 2 |
| Mieru | win-eu-fin-v1 | v3.41.0 | kerlico | v2.7.1 | dual | tcp_gate | 2 | 1 |
| OpenVPN | win-eu-drain-v1 | OpenVPN key-method-2 fixture, Go 1.26.12, ae5e1acf1a44 | kerlico | Kerlico v2.7.1 | common | tcp_gate | 2 | 0 |
| Shadowsocks | win-eu-drain-v1 | v1.25.0 | upstream | v1.25.0 | dual | tcp_gate | 12 | 9 |
| Shadowsocks | win-eu-drain-v1 | v1.25.0 | kerlico | v2.7.1 | dual | tcp_gate | 19 | 11 |
| Shadowsocks | win-eu-drain-v1 | v1.25.0 | kerlico | v2.7.1 | dual | v3 | 3 | 0 |
| Shadowsocks | win-eu-udp-loop-b910ea841634 | v1.25.0 | upstream | v1.25.0 | dual | v3 | 2 | 2 |
| Shadowsocks | win-eu-udp-loop-b910ea841634 | v1.25.0 | kerlico | v2.7.1 | dual | v3 | 3 | 2 |
| SOCKS | win-eu-drain-v1 | sing v0.5.1 | kerlico | v2.7.1 | reference | socks_tcp | 4 | 3 |
| VLESS | win-eu-drain-v1 | v26.12.22 | kerlico | v2.7.1 | dual | tcp_gate | 4 | 1 |
| VLESS | win-eu-drain-v1 | v26.12.22 | upstream | v26.12.22 | dual | tcp_gate | 3 | 0 |
| WireGuard | win-eu-drain-v1 | 0.0.20250522 | upstream | 0.0.20250522 | dual | v3 | 5 | 3 |
| WireGuard | win-eu-drain-v1 | 0.0.20250522 | kerlico | v2.7.1 | dual | v3 | 5 | 2 |
| OpenVPN | win-eu-ovpn-6c6a3b20e175 | OpenVPN key-method-2 fixture, Go 1.26.12, 6c6a3b20e175 | kerlico | Kerlico v2.7.1 | common | tcp_gate | 8 | 6 |
| OpenVPN | win-eu-ovpn-6c6a3b20e175 | OpenVPN key-method-2 fixture, Go 1.26.12, 6c6a3b20e175 | upstream | OpenVPN Community v2.7.10 | common | tcp_gate | 6 | 6 |
| OpenVPN | win-eu-ovpn-7f89e5f4e9b6 | OpenVPN key-method-2 fixture, Go 1.26.12, 7f89e5f4e9b6 | kerlico | Kerlico v2.7.1 | common | tcp_gate | 6 | 6 |
| OpenVPN | win-eu-ovpn-7f89e5f4e9b6 | OpenVPN key-method-2 fixture, Go 1.26.12, 7f89e5f4e9b6 | upstream | OpenVPN Community v2.7.10 | common | tcp_gate | 7 | 6 |
| Shadowsocks | win-eu-udp-classic-2f3a992b | v1.25.0 | upstream | v1.25.0 | dual | v3 | 4 | 4 |
| Shadowsocks | win-eu-udp-classic-2f3a992b | v1.25.0 | kerlico | v2.7.1 | dual | v3 | 4 | 4 |
| Hysteria 2 | win-eu-udp-ten-7594f914 | app/v2.14.1 | upstream | app/v2.14.1 | dual | v3 | 1 | 0 |
| Hysteria 2 | win-eu-udp-ten-7594f914 | app/v2.14.1 | kerlico | v2.7.1 | dual | v3 | 1 | 1 |
| WireGuard | win-eu-udp-ten-7594f914 | 0.0.20250522 | kerlico | v2.7.1 | dual | v3 | 1 | 0 |
| VLESS | win-eu-command-62f45c3f | Xray-core v26.12.22 source-linked CommandUdp | kerlico | Kerlico v2.7.1 | common | tcp_gate | 1 | 0 |
| VLESS | win-eu-xudp-4873a367 | v26.12.22 | kerlico | v2.7.1 | dual | tcp_gate | 1 | 0 |

## Endpoint and resource readings

Elapsed milliseconds are relative to each recorder. No shared start time is implied. Null means unreported. Empty arrays contain no samples. A skipped session can have resource readings without application events. The [method](method.md) defines application counters and the treatment of partial windows.

- `status` preserves the original outcome. The reason and phase describe the reporting stage. The exception field retains the error class without the message. Endpoint marks identify reported milestones in observation order. `exit_codes` lists server and client in order. Where reported, `endpoint_result` gives two flags for whether outer and inner components had exited before shutdown, followed by their final exit codes in the same order. A negative code denotes a signal.
- `server_before` gives interval ms, CPU idle percent, non-loopback Mbit/s in both directions, available MiB, memory pressure stall percent, pages swapped in, pages swapped out and out-of-memory events. `server_during` has the same first four fields followed by resident KiB, memory pressure percent, the combined paging and out-of-memory increment and estimated background CPU percent. `server_bytes` and `server_ms` give the reported traffic total and measurement duration.
- `client_history` gives elapsed ms, cumulative receive and send bytes, available memory bytes, peak test memory bytes and background CPU percent. `client_totals` includes interface bytes, elapsed ms, CPU microseconds, memory bytes and sample counts where available. The per-component CPU and memory counters in `stats` and `carrier` use microseconds and KiB. Transport bytes include encapsulation and cannot establish application delivery.
- Where available, each `vm` sample gives increments in pages swapped in, pages swapped out and out-of-memory events. Preparation and active samples have separate arrays. The active series describes the monitoring interval and can include a stop before the application started. Array positions cannot synchronize readings across endpoints or identify the cause of a stop.

## Final checks

The start flag describes the application. The original check records the overall final result. The end check reports the separate end-of-run condition, which can be false if the session never started. [Follow-up readings](field-rechecks.jsonl) record subsequent observations of remaining processes and files. They cannot change the original outcome. The last three columns sum the active monitoring samples. A dash means that the individual counters were unavailable.

| Case | Server | Attempt | Outcome | Started | Original check | Rechecks | Passed | Pages in | Pages out | OOM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| vless.vision.tcp | upstream | 2 | skipped | False | False | 2 | 2 | — | — | — |
| anytls.shadowtls-v2.tcp | kerlico | 2 | skipped | False | False | 2 | 2 | 1 | 0 | 0 |

## Separate UDP measurements

Each driver build has its own series. Association reports give mode, upload and download datagrams, and transmitted and received bytes. CommandUdp reports give the command, flow, mode and packet counts. XUDP exposes no such packet counters. No missing count is inferred from encrypted traffic. Four probes at R0 provide no rate. At higher levels the application events retain the warm-ups, steady windows and any interruptions.

| Driver | Case | Server | Attempt | Rung | Outcome | Stop | Client probes | Steady readings |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| win-eu-gated-native-b16c9793 | anytls.tls-uot-v2-connect.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-gated-native-b16c9793 | anytls.tls-uot-v2-connect.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-gated-native-b16c9793 | anytls.tls-uot-v2-nonconnect.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-gated-native-b16c9793 | anytls.tls-uot-v2-nonconnect.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-gated-native-b16c9793 | anytls.tls-uot-v1.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-gated-native-b16c9793 | anytls.tls-uot-v1.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-gated-native-b16c9793 | anytls.tls-uot-v2-connect.udp | kerlico | 2 | 1 | failed | client result | 12 | 0 |
| win-eu-gated-shadow-2d24a32a | anytls.shadowtls-v3-uot-v2-connect.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-gated-shadow-2d24a32a | anytls.shadowtls-v3-uot-v2-nonconnect.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-gated-shadow-2d24a32a | anytls.shadowtls-v3-uot-v1.udp | kerlico | 1 | 0 | skipped | server setup | — | 0 |
| win-eu-gated-shadow-2d24a32a | anytls.shadowtls-v3-uot-v1.udp | kerlico | 2 | 0 | ok | — | 4 | 0 |
| win-eu-gated-shadow-2d24a32a | anytls.shadowtls-v3-uot-v2-connect.udp | kerlico | 2 | 1 | failed | client result | 12 | 0 |
| win-eu-gated-native-b16c9793 | anytls.tls-uot-v2-connect.udp | upstream | 2 | 1 | failed | client result | 12 | 0 |
| win-eu-command-62f45c3f | vless.vision-direct-udp.udp | kerlico | 1 | 0 | failed | client shutdown | 4 | 0 |
| win-eu-xudp-4873a367 | vless.vision.udp | kerlico | 1 | 0 | skipped | server setup | — | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-256-gcm-tls-ekm.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-256-gcm-tls-ekm.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-256-gcm-prf.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-256-gcm-prf.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-128-gcm-tls-ekm.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-128-gcm-tls-ekm.udp | upstream | 1 | 0 | skipped | server setup | — | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-128-gcm-tls-ekm.udp | upstream | 2 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-128-gcm-prf.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.aes-128-gcm-prf.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.chacha20-poly1305-tls-ekm.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.chacha20-poly1305-tls-ekm.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.chacha20-poly1305-prf.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-ovpn-7f89e5f4e9b6 | openvpn.chacha20-poly1305-prf.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-udp-ten-7594f914 | wireguard.ikpsk2.udp | kerlico | 1 | 0 | skipped | client preparation | — | 0 |
| win-eu-udp-ten-7594f914 | hysteria2.quic-none.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-udp-ten-7594f914 | hysteria2.quic-none.udp | upstream | 1 | 0 | skipped | server setup | — | 0 |
| win-eu-udp-classic-2f3a992b | shadowsocks.aes-256-gcm.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-udp-classic-2f3a992b | shadowsocks.aes-256-gcm.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-udp-classic-2f3a992b | shadowsocks.chacha20-ietf-poly1305.udp | kerlico | 1 | 0 | ok | — | 4 | 0 |
| win-eu-udp-classic-2f3a992b | shadowsocks.chacha20-ietf-poly1305.udp | upstream | 1 | 0 | ok | — | 4 | 0 |
| win-eu-udp-classic-2f3a992b | shadowsocks.aes-256-gcm.udp | kerlico | 2 | 1 | ok | — | 12 | 2 |
| win-eu-udp-classic-2f3a992b | shadowsocks.aes-256-gcm.udp | upstream | 2 | 1 | ok | — | 12 | 2 |
| win-eu-udp-classic-2f3a992b | shadowsocks.chacha20-ietf-poly1305.udp | kerlico | 2 | 1 | ok | — | 12 | 2 |
| win-eu-udp-classic-2f3a992b | shadowsocks.chacha20-ietf-poly1305.udp | upstream | 2 | 1 | ok | — | 12 | 2 |

The first Kerlico Vision Direct CommandUdp attempt completed four probes. The first took 1024.4969 ms and the median was 241.5274 ms. The client stream ended during shutdown. The server and client returned 1 and 2 respectively. The attempt failed without a wire report or a rate.

## Paging and later observations

In row 89 of the [European records](field-europe.jsonl), the upstream Shadowsocks 2022 AES-256-GCM TCP attempt stopped during the final 955 Mbit/s download. The server reported paging. Active monitoring recorded 1,975 pages swapped out, zero pages swapped in and zero out-of-memory events. The client recorded receiver status 16 without a final commit or matching sender event. Seven earlier steady windows had matching receipts. The final download supplied no confirmed rate. These readings cannot establish why the transfer stopped.

The [separate checks](field-pressure-rechecks.jsonl) retain the active counters once in review 1. Later entries describe subsequent observations in review order. They add no attempts and leave the failure unchanged. A false flag means a check did not pass. Null means the reading was unavailable. Neither value identifies a cause.

Quiet checks passed at reviews 4, 6, 8, 13. Quiet checks did not pass at reviews 3, 11. One or more server readings were unavailable at review 5. The baseline check did not pass at review 9. The two server checks and the intervening quiet check at reviews 12 through 14 all passed.

The initial and later entries give the server match and baseline flags followed by counts of remaining components and files. The quiet samples give CPU busy percent, peak Mbit/s, memory and I/O pressure readings in pairs, pages swapped in and out, and out-of-memory events.

Each quiet check used 23 sample points with a requested delay of 0.7 seconds between points. The first two fields report peak system CPU busy percentage and peak combined receive and send traffic outside loopback. Each Linux pressure pair gives some followed by full. For each counter the value is the largest increase in cumulative stall time between adjacent samples, in microseconds. The values are neither percentages nor sums across the check.

The classic Shadowsocks UDP file covers AES-256-GCM and ChaCha20-IETF-Poly1305 only. Each R1 attempt follows a successful R0 for the same case and implementation. AES-128-GCM remains in the original series.

The native UDP series uses a separate set of ten client configurations. An R1 attempt requires a prior R0 pass for the same case and implementation in that file. The older Shadowsocks AES-128-GCM series has its own records. Native transport counters include encapsulation and cannot establish how many application datagrams arrived.
