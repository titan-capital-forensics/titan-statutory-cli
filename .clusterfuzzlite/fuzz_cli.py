# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT

import sys
import atheris

with atheris.instrument_imports():
    from titan_statutory.cli import CliUsageError, verify_ed25519, validate_endpoint, parse_cli_args

_EXPECTED_ERRORS = (CliUsageError, ValueError, TypeError, SystemExit, OverflowError)


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    if len(data) >= 96:
        try:
            ok = verify_ed25519(
                data[:32],
                data[32:64],
                data[64:128] if len(data) >= 128 else data[64:],
            )
            assert isinstance(ok, bool)
        except _EXPECTED_ERRORS:
            pass
    try:
        validate_endpoint(fdp.ConsumeUnicodeNoSurrogates(128))
    except _EXPECTED_ERRORS:
        pass
    try:
        parse_cli_args([
            fdp.ConsumeUnicodeNoSurrogates(32),
            fdp.ConsumeUnicodeNoSurrogates(32),
        ])
    except _EXPECTED_ERRORS:
        pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
