# Previous European client

EU-PILOT used the same fixed Japanese server as JP-C. Its seven protocol attempts produced two selected steady windows. All attempts, including earlier failures, belong to this archive. The replacement client EU-C starts a separate series. The [primary report](README.md), its latency summaries and the [upstream comparison](upstream.md) exclude EU-PILOT.

| Evidence | Contents |
|---|---|
| [Attempts](eu-pilot-attempts.csv) and [raw sessions](eu-pilot-sessions.jsonl) | All seven attempts with timing, preflight, exit codes and any failure reasons. |
| [Windows](eu-pilot-windows.csv) and [resource samples](eu-pilot-resources.jsonl) | Paired and unpaired steps, relative intervals, CPU and network counters. |
| [Direct checks](eu-pilot-direct.csv) and [raw direct records](eu-pilot-direct.jsonl) | Five attempts including four completed low-rate windows. |
| [Setup attempts](eu-pilot-pilots.jsonl), [loopback](local-europe.jsonl) and [system observations](europe-io.jsonl) | Preliminary echo exchanges, a local check and independent system samples. |

In the fourth Shadowsocks 2022 AES-128 TCP attempt, both peers confirmed the late upload warm-up with status 14. The 35 Mbit/s steady step delivered 23.592960 Mbit/s on time for upload and 35.000000 Mbit/s for download. Final delivery reached 100% in both directions. The later 105 Mbit/s upload stopped at a traffic guard with only one peer record. A separate classic Shadowsocks attempt ended in warm-up without an agreed delivery count. See the [method](method.md) and [control observations](controls.md#eu-pilot-system-observations).
