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
    # Hermetic offline check (test_version_and_catalog hits live HTTPS; --version verified in flake checks.cli-smoke).
    PYTHONPATH=. ${python.interpreter} -W error -m unittest -v tests.test_cli.TestTitanStatutoryCLI.test_reject_nonfinite_json_constants tests.test_cli.TestTitanStatutoryCLI.test_validate_endpoint_blocks_invalid_scheme tests.test_cli.TestTitanStatutoryCLI.test_ed25519_rfc8032_vector1_and_tamper_rejection tests.test_cli.TestTitanStatutoryCLI.test_parse_bounded_numeric_and_hs_code tests.test_cli.TestTitanStatutoryCLI.test_ed25519_rejects_malleable_high_s_and_bad_base64 tests.test_cli.TestTitanStatutoryCLI.test_validate_endpoint_blocks_non_loopback_http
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
