# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT
#
# RFC 166 (pkgs/by-name) compatible Nixpkgs derivation for titan-statutory-gate.
{
  lib,
  buildPythonApplication,
  setuptools,
  python,
  src ? ../..,
}:

buildPythonApplication rec {
  pname = "titan-statutory-gate";
  version = "0.2.1";
  pyproject = true;

  inherit src;

  build-system = [ setuptools ];

  # Zero third-party Python runtime dependencies (stdlib-only Ed25519 + CLI).
  dependencies = [ ];

  checkPhase = ''
    runHook preCheck
    PYTHONPATH=. ${python.interpreter} -W error -m unittest discover -s tests -v
    runHook postCheck
  '';

  pythonImportsCheck = [
    "titan_statutory"
    "titan_statutory.cli"
  ];

  meta = {
    description = "Zero-dependency statutory applicability diagnostics CLI (TITAN Capital Forensics LLC)";
    homepage = "https://titancapitalforensics.com";
    changelog = "https://github.com/titan-capital-forensics/titan-statutory-cli/blob/v${version}/CHANGELOG.md";
    license = lib.licenses.mit;
    mainProgram = "titan-statutory";
    platforms = lib.platforms.unix;
  };
}
