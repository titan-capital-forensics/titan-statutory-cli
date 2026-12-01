# TITAN Statutory Gate CLI

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17353/badge)](https://www.bestpractices.dev/projects/17353) [![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/titan-capital-forensics/titan-statutory-cli?label=openssf%20scorecard)](https://scorecard.dev/viewer/?uri=github.com/titan-capital-forensics/titan-statutory-cli) [![REUSE status](https://api.reuse.software/badge/github.com/titan-capital-forensics/titan-statutory-cli)](https://api.reuse.software/info/github.com/titan-capital-forensics/titan-statutory-cli) [![SWH](https://archive.softwareheritage.org/badge/origin/https://github.com/titan-capital-forensics/titan-statutory-cli/)](https://archive.softwareheritage.org/swh:1:snp:943c79c371eef7d8f07d783320cebab1d9d4370e) [![OpenChain ISO/IEC 5230:2020](https://img.shields.io/badge/OpenChain-ISO%2FIEC%205230%3A2020%20Conformant-006699.svg)](https://github.com/titan-capital-forensics/.github/blob/main/OPEN_SOURCE_COMPLIANCE_PROGRAM.md) [![OpenChain ISO/IEC 18974:2023](https://img.shields.io/badge/OpenChain-ISO%2FIEC%2018974%3A2023%20Conformant-006699.svg)](https://github.com/titan-capital-forensics/.github/blob/main/OPEN_SOURCE_SECURITY_ASSURANCE_PROGRAM.md) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency statutory applicability diagnostics CLI published by **TITAN Capital Forensics LLC** (`Registered Jurisdiction: Albuquerque, New Mexico, USA`).

## Security & Portability Architecture
- **Dual Standalone Implementations (`100%` Parity)**:
  - **Node.js (`bin/cli.js`)**: Pure built-in `node:https` / `node:http` + `AbortController` (`10s` hard wall-clock timeout) + `<= 2 MiB` streaming body ceiling + `node:crypto` Ed25519 signature verification. Zero external npm packages and zero Python dependency.
  - **Python (`titan_statutory/cli.py`)**: Pure Python standard library (`http.client`, `ssl` with explicit `TLSv1.2+` minimum & default certificate verification, `decimal`, `hashlib`), automatically preferring the standard OpenSSL-backed `cryptography` library for Ed25519 verification when installed with a zero-dependency RFC 8032 public-key verifier fallback + `10s` wall-clock timeout + `<= 2 MiB` streaming body ceiling.
- **Deterministic Exit Codes**:
  - `0`: Success (`--help`, `--version`, or verified diagnostic execution)
  - `2`: Invalid CLI argument, missing required flag, or out-of-bounds parameter
  - `3`: Network, timeout, HTTP status, payload limit, Ed25519 verification, or MCP JSON-RPC error
- **Zero Freebies**: Strictly returns stateless statutory applicability diagnostics, penalty exposure tiers, cryptographic receipt hashes, and official portal checkout URLs. All certified calculations and forensic workpapers remain gated behind licensed checkout.

## Installation & Standalone Execution

### Node.js (`npx` / npm)
```bash
# Run directly via npx (zero dependencies)
npx @titan-capital-forensics/statutory-cli --version
npx @titan-capital-forensics/statutory-cli catalog

# Or install globally
npm install -g @titan-capital-forensics/statutory-cli
titan-statutory --version
titan-statutory catalog
```

### Python (`pip` / `venv`)
```bash
python3 -m pip install .
titan-statutory --version
titan-statutory catalog
```

## Global CLI Flags & Interface Reference
| Flag / Command | Input / Type | Behavior |
|---|---|---|
| `catalog` | Subcommand | Prints all supported statutory diagnostic tools (human text or `--json` schema `{ "tools": [...] }`). |
| `--json` | Boolean flag | Emits machine-readable JSON diagnostics to `stdout`. |
| `--endpoint <url>` | `https://...` (or loopback `http://127.0.0.1`) | Overrides remote MCP JSON-RPC endpoint; enforces `TLSv1.2+` with certificate verification and rejects non-loopback plaintext HTTP. |
| `--verify-signature` | Boolean flag | Fails closed (`exit 3`) unless response carries a valid canonical RFC 8032 Ed25519 signature (`S < L`). |
| `--pubkey <base64>` | 32-byte Base64 | Overrides the default 32-byte Ed25519 authority public key. |
| `--version` / `--help` | Boolean flag | Prints version (`0.2.1`) or complete flag reference (`exit 0`). |

## Usage Examples
```bash
# List available statutory tools (human or machine-readable JSON)
titan-statutory catalog
titan-statutory catalog --json

# EU CBAM Reg. 2023/956 & 2025/2083 (50t threshold)
titan-statutory check-cbam --cn-or-hs 7208.10 --annual-mass 100

# US IRS Section 179D (Form 7205) & DoD CMMC readiness
titan-statutory check-179d --sqft 25000 --wage-met --exempt

# UAE QFZP (Decree-Law 47/2022) & EU GDPR Art. 3/30/35 applicability
titan-statutory check-einvoice --non-qual-pct 25 --non-qual-aed 50000
titan-statutory check-qfzp --non-qual-pct 25 --non-qual-aed 50000 --json
```

## Official TITAN Capital Forensics LLC Commercial Portals
Registered Jurisdiction: **Albuquerque, New Mexico, USA**

1. **titancapitalforensics.com** — Corporate HQ & Enterprise Forensic Clearance Vault
2. **179dshield.com** — US IRS Section 179D Energy Deduction Verification Engine
3. **qfzpshield.com** — UAE QFZP 0% Tax Shield & De-Minimis Monitor
4. **cbamsovereign.com** — EU CBAM Carbon Border Adjustment Compliance Gate
5. **cisopass.com** — CMMC 2.0 / NIST SP 800-171 SPRS Readiness Gate
6. **drawbacksovereign.com** — US CBP 19 U.S.C. 1313 Duty Drawback Verification Gate
7. **eudrpolygon.com** — EU Deforestation Regulation (Reg. 2023/1115) GeoJSON Gate
8. **getgdprkit.com** — EU GDPR Art. 30 / Art. 35 DPIA Statutory Gate
9. **getworkflowkit.com** — Enterprise Project & Workflow Forensic Audit Gate
10. **icvscorecard.com** — UAE In-Country Value (ICV) Scorecard Verification Gate
11. **rfpsniper.com** — Institutional Solicitation & Procurement Compliance Gate
12. **titandrm.com** — Cryptographic Licensing & Digital Rights Capsule Vault
13. **titan-scribeguard.com** — Clinical & Healthcare Statutory Compliance Gate
14. **titantrustcenter.com** — Cryptographic Attestation & Public Trust Center

Remote MCP Endpoint: `https://mcp.titancapitalforensics.com/mcp`

## Cryptographic Release Verification (Offline Cosign + SLSA Level 3)

Every release publishes deterministic archives with keyless **Sigstore Cosign** bundles (`.sigstore.json`) and **SLSA Level 3** provenance (`.intoto.jsonl`) generated by `slsa-framework/slsa-github-generator`:

```bash
# 1. Verify keyless Cosign bundle pinned strictly to this repository's release workflow identity
cosign verify-blob \
  --bundle v0.2.1-source.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/titan-capital-forensics/titan-statutory-cli/.github/workflows/sign-release.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  v0.2.1-source.tar.gz

# 2. Verify SLSA Level 3 provenance
slsa-verifier verify-artifact v0.2.1-source.tar.gz \
  --provenance-path v0.2.1-source.tar.gz.intoto.jsonl \
  --source-uri github.com/titan-capital-forensics/titan-statutory-cli
```

- **UNESCO / Inria Software Heritage (`ISO/IEC 18670:2025`):** Permanent source archival queued (`Save Request #2712456` at `https://archive.softwareheritage.org/browse/origin/directory/?origin_url=https://github.com/titan-capital-forensics/titan-statutory-cli`)

## Distro Packaging & Continuous Fuzzing

Deterministic distro packaging recipes and verification workflows are maintained in-tree (`packaging-matrix.yml` and `cflite_batch.yml`):

- **Nix Flake / Nixpkgs (RFC 166):** `flake.nix`, `flake.lock`, and `packaging/nixpkgs/package.nix`
- **Debian 13 (Trixie) & Fedora 42 (RPM):** `packaging/debian/` and `packaging/fedora/python-titan-statutory-gate.spec`
- **Homebrew & Experimental GNU Guix:** `packaging/homebrew/titan-statutory-cli.rb` and `packaging/guix/guix.scm`
- **Continuous Fuzzing & OSS-Fuzz Readiness:** `.clusterfuzzlite/` and `packaging/oss-fuzz/` (see `COMPATIBILITY_MATRIX.md`)
