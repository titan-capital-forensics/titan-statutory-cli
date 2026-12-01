# Changelog

All notable changes to `@titan-capital-forensics/statutory-cli` (`titan-statutory-cli`) are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Security & Assurance
- Pinned all GitHub Actions to immutable 40-character commit SHAs.
- Added CodeQL SAST (`python` & `javascript-typescript`), ClusterFuzzLite Atheris fuzzing, keyless Sigstore Cosign release signing, and SLSA Level 3 (`.intoto.jsonl`) provenance.
- Added FSFE REUSE 3.3 SPDX licensing compliance (`REUSE.toml` + `LICENSES/MIT.txt`).
- Added `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and deterministic `unittest` suite (`tests/test_cli.py`).

## [0.2.1] - 2026-11-28
### Added
- Published standalone zero-dependency Node.js (`bin/cli.js`) and Python (`titan_statutory/cli.py`) CLIs with pure-stdlib Ed25519 verification, `10s` wall-clock timeout, and `2 MiB` payload cap.
- Published to npm (`@titan-capital-forensics/statutory-cli@0.2.1`) with OIDC provenance.
