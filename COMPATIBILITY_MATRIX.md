<!-- SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC -->
<!-- SPDX-License-Identifier: MIT -->

# Packaging & Platform Compatibility Matrix (`titan-statutory-cli` v0.2.1)

| Target / Distribution | Artifact Path | Build & Verification Method | CI Verified | Status |
| :--- | :--- | :--- | :---: | :--- |
| **Node.js 20 / 22 / 24 (npm)** | `package.json` (`@titan-capital-forensics/statutory-cli`) | `node --throw-deprecation --test` | Yes | Live on npmjs.org |
| **Python 3.9 – 3.13** | `pyproject.toml` (`titan-statutory-gate`, zero deps) | `python -W error -m unittest` | Yes | Supported |
| **Nix / Nixpkgs (RFC 166)** | `flake.nix`, `flake.lock`, `packaging/nixpkgs/package.nix` | `nix build` + `nix flake check --no-update-lock-file` (`nixos-25.05`) | Yes | Verified in CI |
| **Debian 13 (Trixie)** | `packaging/debian/` | `dpkg-buildpackage -us -uc -b` + `lintian --fail-on error` + `apt-get install` + CLI test | Yes | Verified in CI |
| **Fedora 42 (RPM)** | `packaging/fedora/python-titan-statutory-gate.spec` | `rpmbuild -ba` + `rpmlint` (0 errors) + `dnf install` + `%check` + CLI test | Yes | Verified in CI |
| **Homebrew (Formula)** | `packaging/homebrew/titan-statutory-cli.rb` | Pinned GitHub `v0.2.1` tarball SHA-256 + `ruby -c` syntax gate | Syntax & SHA | Tap-Ready |
| **GNU Guix** | `packaging/guix/guix.scm` | Balanced S-expression & required field lint (`pyproject-build-system`) | Syntax Only | Experimental |
| **ClusterFuzzLite (Atheris)** | `.clusterfuzzlite/` | `google/clusterfuzzlite` batch fuzzing + seed corpus | Yes | Active |
| **Google OSS-Fuzz** | `packaging/oss-fuzz/` | Upstream-ready pack gated behind objective downstream criticality threshold | Readiness Pack | Gated (Not Submitted) |
