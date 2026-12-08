# Crypton Sweep

Crypton Sweep is an open-source CLI for authorized cryptographic exposure
discovery and post-quantum migration planning. It provides separate source
analysis, network TLS discovery, and CycloneDX inventory workflows, each with
explainable findings and local reports. It does not yet merge independent scan
results into one correlated report.

## Install

From crates.io:

```bash
cargo install crypton-sweep
```

From the GitHub repository:

```bash
cargo install --git https://github.com/Gulshan-gaur/crypton-sweep.git \
  --branch main --locked
```

Compiled binaries and the installer are published through GitHub Releases:

```bash
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/Gulshan-gaur/crypton-sweep/releases/latest/download/crypton-sweep-installer.sh | sh
```

## Choose The Scan

| Command | Purpose | Evidence |
|---|---|---|
| `crypton-sweep scan <path>` | Scan an authorized repository or source tree | Libraries, TLS APIs, classical algorithms, PQC references, file/line evidence |
| `crypton-sweep discover ...` | Probe an authorized network scope | Reachable services, TLS version, cipher, key exchange, and signature evidence |
| `crypton-sweep inventory <file>` | Import CycloneDX SBOM/CBOM evidence | Component metadata and cryptographic signals |

Static scans identify migration candidates; they do not prove which code path
is built or negotiated in production. Confirm important claims with build and
configuration review plus an authorized runtime scan.

See [Running and Interpreting Crypton Sweep](docs/running-crypton-sweep.md) for
the command workflow, evidence levels, report category rules, and the Mosquitto
scan-time context.

## Source Cryptography Scan

Run this against an open-source checkout or an authorized local repository:

```bash
mkdir -p reports

crypton-sweep scan /path/to/repository \
  --out reports/repository-crypto.json

crypton-sweep report reports/repository-crypto.json \
  --out reports/repository-crypto.html

crypton-sweep serve reports/repository-crypto.json \
  --out-dir reports
```

The scan recognizes OpenSSL/libssl, wolfSSL, mbedTLS, BoringSSL, rustls,
liboqs, TLS APIs, RSA, ECDSA, X25519, Diffie-Hellman, ML-KEM/Kyber,
ML-DSA/Dilithium, Falcon, SLH-DSA, and SPHINCS+. Findings include source
paths and matching line evidence. The report separates source, library,
configuration, inventory, and runtime-negotiated PQC evidence. A source or
configuration reference does not mean that the algorithm is enabled or used.
The compatibility fields `pqc_supported` and `pqc_ready` count only PQC
primitives exposed by a successful TLS handshake; they do not certify
system-wide PQC readiness. Source reports include candidate, scanned, and
skipped file counts and scanned bytes.

Example for Mosquitto:

```bash
crypton-sweep scan \
  /home/xerxex/friday/testing/crypton-sweep-research/mosquitto \
  --out reports/mosquitto-crypto.json
```

## Authorized Network Discovery

Scan only systems you own or have written permission to assess:

```bash
crypton-sweep discover \
  --target 192.168.1.10-192.168.1.38 \
  --ports 22,80,443,1883,8883,8443 \
  --tls \
  --out reports/network.json

crypton-sweep report reports/network.json \
  --out reports/network.html

crypton-sweep serve reports/network.json --out-dir reports
```

Supported targets include a single IPv4 address, CIDR, and inclusive IPv4
ranges such as `192.168.1.10-38`. Use `--all-ports` only for a bounded,
authorized host:

```bash
crypton-sweep discover \
  --target 192.168.1.38 \
  --all-ports --tls --timeout-ms 300 \
  --out reports/full-host.json
```

Port `1883` is a review signal because it conventionally carries MQTT; the scan
does not confirm the application protocol or whether it is protected. Port
`8883` is labeled MQTT over TLS by convention. A reachable port without usable
TLS evidence is reported as not characterized, not as proof of compromise or
proof of safety.

## CycloneDX Inventory

Crypton Sweep can import a CycloneDX SBOM or CBOM-style document and export a
normalized CycloneDX report:

```bash
crypton-sweep inventory input.cdx.json \
  --out reports/inventory.json

crypton-sweep report reports/inventory.json \
  --out reports/inventory.html

crypton-sweep export-cyclonedx reports/inventory.json \
  --kind cbom --out reports/crypton-cbom.cdx.json
```

`inventory` is component analysis. It is different from `scan`, which reads
source and configuration files directly. A complete assessment can combine
source evidence, CycloneDX evidence, and runtime network evidence.

## Reports

Reports are self-contained HTML files with:

- Exposure profile and migration posture
- Classical, hybrid, and PQC algorithm signals
- Risk findings and recommended actions
- Asset/component inventory
- Cryptographic knowledge graph
- Evidence source and collection limitations
- Browser **Save to PDF** support

### Preview

The interactive terminal provides a guided entry point for both direct and
slash commands:

![Crypton Sweep interactive terminal](assets/terminal.png)

The generated dashboard presents the exposure profile, migration posture,
cryptographic knowledge graph, findings, and asset evidence in one offline
report:

![Crypton Sweep cryptographic exposure report](assets/report.png)

The report embeds its monochrome Crypton Sweep mark, so the HTML and saved PDF
remain self-contained when shared with an authorized reviewer.

The native server listens on `127.0.0.1:8765` by default:

```text
http://127.0.0.1:8765/repository-crypto.html
```

Use `--no-browser` on a headless host. Use `--host 0.0.0.0` only when an
authorized remote user needs access. The Python report server remains available
for source checkouts, but is not required by the installed CLI.

## Interactive CLI

Run without a subcommand:

```bash
crypton-sweep
```

Both direct and slash commands are supported:

```text
crypton-sweep > scan /path/to/repository --out reports/source.json
crypton-sweep > /discover --target 192.168.1.38 --ports 443,8883 --tls --out reports/net.json
crypton-sweep > /serve reports/source.json --out-dir reports
crypton-sweep > /exit
```

Use `--no-animation` or `NO_COLOR=1` for CI and plain logs. The source command
`crypto-scan` remains a compatibility alias for `scan`.

## Evidence Boundaries

- TCP reachability does not prove encryption or authentication.
- A failed TLS probe is not proof of a vulnerability.
- Source matches are migration evidence, not proof of runtime negotiation.
- CycloneDX evidence describes declared or collected inventory.
- The scanner only sees services reachable from its execution vantage point.
- Reports remain local unless the operator explicitly shares them.

## Development

```bash
cargo fmt --check
cargo check --all-targets --locked
cargo test --all-targets --locked
cargo package --locked
```

The main implementation is in `src/main.rs`. Report rendering is in the Rust
binary; `scripts/serve_report.py` only serves an already generated HTML file.

## Release

Releases use semantic-version tags such as `v0.2.0`:

```bash
cargo publish --dry-run --locked
git tag -a v0.2.0 -m "Crypton Sweep v0.2.0"
git push origin main --follow-tags
```

The tag workflow builds Linux, Intel macOS, Apple Silicon macOS, and Windows
archives and creates the GitHub Release. Crates.io publication is available
through the repository workflow after `CARGO_REGISTRY_TOKEN` is configured.

Never publish scan results, credentials, customer data, `target/`, or local
reports in a release.

## License

Apache-2.0. See [LICENSE](LICENSE).
