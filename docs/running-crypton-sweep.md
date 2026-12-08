# Running and Interpreting Crypton Sweep

Crypton Sweep collects cryptographic evidence through three separate workflows: source-tree scanning, CycloneDX inventory import, and authorized network discovery. Run the workflow that matches the evidence you have. Each command writes a JSON report; render that report to HTML when you want a browser view.

## Build

From the Crypton Sweep repository:

```bash
cargo build --release
```

The executable is `target/release/crypton-sweep`. The examples below use `cargo run --release` so Cargo invokes the same release build.

## Scan application source

```bash
cargo run --release -- scan /path/to/application --out reports/source-scan.json
cargo run --release -- report reports/source-scan.json --out reports/source-scan.html
```

This searches supported text files for cryptographic library, API, algorithm, and configuration references. It reports file and line evidence, along with counts for discovered, scanned, and skipped files and scanned bytes. A matched reference is a lead for review: it does not prove that code is built, enabled, linked, or used by a deployed service.

## Import a CycloneDX inventory

```bash
cargo run --release -- inventory /path/to/bom.json --out reports/inventory.json
cargo run --release -- report reports/inventory.json --out reports/inventory.html
```

Inventory declarations describe components and algorithms listed in the supplied SBOM or CBOM. They do not show which algorithms a running endpoint negotiates.

## Discover authorized network services

```bash
cargo run --release -- discover \
  --target 192.0.2.10 \
  --ports 443,8443,1883 \
  --tls \
  --out reports/network-scan.json
cargo run --release -- report reports/network-scan.json --out reports/network-scan.html
```

Replace the example address with a system you are authorized to assess. `--tls` asks the OpenSSL client to probe reachable TLS endpoints. TCP reachability alone does not establish the application protocol or its encryption behavior. Network discovery, source scanning, and inventory import currently produce separate reports; they are not automatically correlated into a single system-wide assessment.

To open the JSON report in a local browser server instead of writing HTML directly:

```bash
cargo run --release -- serve reports/network-scan.json
```

## Read the PQC evidence fields

| Evidence level | Meaning |
| --- | --- |
| `source_reference` | A PQC algorithm name appears in scanned source text. |
| `library_reference` | A recognized PQC library reference appears without a specific PQC algorithm name. |
| `configuration_reference` | A PQC algorithm name appears in a recognized configuration file; the effective deployed setting is not verified. |
| `inventory_declaration` | A PQC algorithm is listed in the supplied CycloneDX component data. |
| `runtime_handshake_no_pqc_signal` | TLS negotiation succeeded, but the probe output exposed no recognized PQC primitive. |
| `runtime_negotiated` | Successful TLS probe output exposed a recognized PQC primitive or group. |
| `none` | No PQC signal was identified in that asset's evidence. |

The report's `pqc_runtime_verified` count is the number of assets with a recognized PQC primitive in successful TLS probe output. The older `pqc_ready` and `pqc_supported` JSON names remain for compatibility and carry that same narrow count; they do not certify whole-system PQC readiness. A PQC signature observation is distinct from a hybrid key exchange, which is reported only when the observed group contains classical and PQC KEM components.

## Understand the summary categories

- **Classical-only TLS (observed)** (`classical_only`): a reachable network asset has a successful TLS observation, its recorded profile contains a recognized classical cryptographic algorithm, and no PQC primitive was exposed by the probe. Source and inventory references alone never increment this count.
- **PQC runtime observed** (`pqc_runtime_verified`, also serialized under legacy `pqc_ready`): a successful TLS probe exposed a recognized PQC algorithm or group. This is endpoint evidence, not system certification.
- **Proxy-fit review** (`proxy_review_required`; compatibility alias `proxy_candidates`): a reachable service matches the current review rule: a successful TLS observation includes a classical algorithm without a PQC runtime signal, or TCP port 1883 is reachable. This is a prompt to check protocol, application routing, and compatibility. It does not establish that MQTT is running or that a proxy will fit.
- **High risk** (`high_risk`): an asset's calculated score is at least 60. The current score adds 45 for a recognized classical algorithm; 25 for a successful TLS observation without a PQC signal; 70 for reachable TCP port 1883; 10 when there is no successful TLS observation on another nonzero port; and 15 more when a TLS probe fails on port 443 or 8443. Scores are capped at 100. Bands are low (0–29), medium (30–59), and high (60–100). These are prioritization rules, not a protocol identification result or security certification.

The port-1883 rule is deliberately described as a review signal. The scanner sees that the TCP port is open; it does not perform an MQTT protocol exchange to confirm the listener or whether the application layer is protected.

## Interpreting the Mosquitto scan time

The Mosquitto release-mode source-scan measurement reports **0.064383 seconds on average (sample standard deviation 0.003774)**. It averages 30 invocations of the prebuilt Crypton Sweep 0.1.2 binary over the same Mosquitto source revision: 1,503 files and 6,619,297 bytes. Each invocation scans the source tree and writes a JSON result. This is not a network scan, an HTML render, or a build time.

As you clarified, the approximately **1.56-second** value in Section 3.3 came from the previous TestSSL run against Mosquitto. That run measures a live TLS endpoint assessment; the **0.064-second** value measures Sweep scanning Mosquitto's local source tree. They are different workloads, so they should not be presented as a like-for-like speedup or regression. TestSSL findings are valid for the specific TLS-enabled address and port that was scanned. Mosquitto commonly uses port 8883 for TLS and 1883 for unencrypted MQTT, unless configured otherwise.
