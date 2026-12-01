<!--
SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
SPDX-License-Identifier: MIT
-->

# Governance — `titan-statutory-cli`

## 1. Project Stewardship
`titan-statutory-cli` is an MIT-licensed, zero-runtime-dependency CLI (Node.js and Python implementations) maintained by **TITAN Capital Forensics LLC**. Current active maintainer bus factor is **`1`** (`@shady-ismail-titan`).

## 2. Decision-Making & Change Control
- Changes merge via Pull Request after all automated checks pass (`node --throw-deprecation --test`, `python -W error -m unittest`, `CodeQL`, `FSFE REUSE 3.3`).
- Breaking CLI flags or JSON output schema changes require a public GitHub Issue RFC open for at least 7 days and a SemVer version increment in [CHANGELOG.md](CHANGELOG.md).

## 3. Earned Maintainer Ladder (`bus_factor = 1 -> >= 2`)
1. **Contributor:** Submits DCO-signed PRs (`git commit -s`, per `https://developercertificate.org/`).
2. **Cryptographic Custodian:** Independent peer verifying release archives with `scripts/verify-release.sh` (zero write/org permissions). See [CUSTODIAN.md](CUSTODIAN.md).
3. **Co-Maintainer:** Awarded to an independent contributor (distinct affiliation) after `>= 5` non-trivial merged PRs over `>= 90` calendar days and constructive public code reviews.

## 4. Continuity & Succession
- While `bus_factor = 1`, the repository is MIT-licensed and archived on npm, CERN Zenodo, and UNESCO Software Heritage so users retain perpetual access. Once `>= 2` maintainers exist, active maintainers govern releases by simple majority.
- Automated dependency bots (`dependabot[bot]`, `renovate[bot]`) are exempt from manual DCO trailers.

## 5. Security & Disclosure
Report security issues privately per [SECURITY.md](SECURITY.md).

> **OpenSSF Best Practices Disclosure:** Current badge level is **Passing** (`#17353`, `bus_factor = 1`). This project does **not** claim OpenSSF Silver or Gold certification until all Silver criteria—including `>= 2` independent maintainers—are formally verified.
