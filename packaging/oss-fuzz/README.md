<!-- SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC -->
<!-- SPDX-License-Identifier: MIT -->

# Google OSS-Fuzz Readiness Pack (`titan-statutory-cli`)

Upstream-ready Google OSS-Fuzz configuration (`project.yaml`, `Dockerfile`, `build.sh`) mirroring `.clusterfuzzlite/`.

## Honest Status & Objective Criticality Gate

**Current status:** **NOT YET SUBMITTED** to `google/oss-fuzz` (gated by downstream adoption).

- [x] Zero-dependency pure-Python RFC 8032 Ed25519 + SSRF/endpoint parser Atheris harness with seed corpus
- [x] Green ClusterFuzzLite CI (`cflite_batch.yml`)
- [ ] Sustained 30-day green weekly ClusterFuzzLite streak
- [ ] Upstream distro distribution (npm + Nixpkgs / Debian / Fedora / Homebrew) and >= 5 independent downstream dependents
