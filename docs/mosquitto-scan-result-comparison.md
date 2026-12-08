# Mosquitto Scan Result Comparison

## Result

The two reported times describe different Crypton Sweep evaluation paths:

| Tool and run | What was scanned | Reported time | What the result represents |
| --- | --- | ---: | --- |
| Crypton Sweep 0.1.2, release mode | Local Mosquitto source tree: 1,503 files and 6,619,297 bytes | **0.064383 s mean** (SD 0.003774; 30 invocations) | Static source and configuration text scan for cryptographic indicators |
| TestSSL, latest Mosquitto run | Mosquitto's live TLS endpoint | **1.56 s** (reported run) | Network assessment of the configured TLS listener |

## Interpretation

The TestSSL run takes about 24.2 times as long by simple division, but that ratio is not a meaningful speed comparison. Sweep reads files from a local source checkout. TestSSL connects to a running TLS service and performs endpoint checks. The tools inspect different inputs and produce different evidence, so the results are complementary rather than head-to-head.

Sweep's source scan can identify cryptographic references in Mosquitto's code and configuration. TestSSL can describe TLS behavior exposed by the specific running listener it reaches. A TestSSL result applies to that address and port; it does not establish the behavior of every Mosquitto deployment.

## Paper wording

> Crypton Sweep's release-mode source scan of the Mosquitto checkout averaged 0.064383 seconds across 30 invocations while scanning 1,503 files (6,619,297 bytes). A separate TestSSL run against a live Mosquitto TLS endpoint took 1.56 seconds. These measurements cover different workloads—local source analysis and network TLS endpoint assessment—and are reported separately; their elapsed times are not a direct performance comparison.

The TestSSL version, endpoint address and port, and run settings were not included with the 1.56-second figure supplied for this comparison. Add those from the original TestSSL output before publishing the number as a reproducible result.
