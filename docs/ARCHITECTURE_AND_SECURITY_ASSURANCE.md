<!--
SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
SPDX-License-Identifier: MIT
-->

# Architecture, Security Assurance Case & Roadmap — `titan-statutory-cli`

## 1. Architecture Overview
`titan-statutory-cli` ships parallel, **zero-runtime-dependency** CLI implementations in Python and Node.js:

- `titan_statutory/cli.py` & `bin/cli.js`: Stateless statutory lookup, offline RFC 8032 Ed25519 signature verification (`verify_ed25519` implemented purely on Python stdlib / Node `node:crypto`), strict JSON parser rejecting `NaN`/`Infinity` (`_reject_json_constant`), and log-injection sanitization (`_sanitize_log_line`).
- `tests/test_cli.py`, `tests/cli.test.js`, and `.clusterfuzzlite/fuzz_cli.py`: Cross-runtime parity tests and fuzzing coverage.

## 2. Security Design & Threat Model (Assurance Case)
| Security Property | Enforcement Mechanism | Verification Evidence |
| :--- | :--- | :--- |
| Zero third-party runtime supply-chain risk | `dependencies: {}` in `package.json`; stdlib-only in `pyproject.toml` | `package.json`, `pyproject.toml` |
| Strict input & JSON hardening | Rejects non-finite JSON constants, control-char log injection, invalid endpoints | `tests/test_cli.py`, `tests/cli.test.js`, `fuzz_cli.py` |
| Offline cryptographic verification | Pure Ed25519 verification (`verify_ed25519`) without external C extensions | `titan_statutory/cli.py`, `bin/cli.js` |
| Multi-runtime CI & security scanning | Node `20`/`22`/`24`, Python `3.10`–`3.13`, `CodeQL`, `ClusterFuzzLite`, `Scorecard` (`8.2/10`) | `.github/workflows/*.yml` |
| Signed releases & provenance | npm SLSA v1 provenance + Cosign `.sigstore.json` + SLSA L3 `.intoto.jsonl` + `scripts/verify-release.sh` | `.github/workflows/{publish-npm,sign-release}.yml` |
| License hygiene | `FSFE REUSE 3.3` CI enforcement (`MIT`) | `REUSE.toml`, `.github/workflows/ci.yml` |

## 3. Coding Standards & Testing Policy
- Zero external runtime dependencies are permitted without an approved public RFC.
- Both `node --throw-deprecation --test tests/cli.test.js` and `python -W error -m unittest discover -s tests -v` must pass on every Pull Request.

## 4. Roadmap
- **v0.2.x (Current):** Zero-dependency Node/Python parity CLI, npm SLSA v1 provenance, OpenSSF Best Practices Passing (`#17353`, `115%`), Scorecard `8.2/10`.
- **v0.3.x (Next):** Onboard independent Cryptographic Custodian (`CUSTODIAN.md`), add cross-runtime golden test vectors via `good-first-issue`, prepare Linux/Nix packaging.
- **v1.0.0:** Stable CLI contract with `>= 2` independent maintainers toward OpenSSF Silver/Gold.
