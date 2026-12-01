# Contributing to TITAN Statutory Gate CLI

Thank you for your interest in contributing to `titan-statutory-cli`.

## Requirements
- All commits MUST include a Developer Certificate of Origin sign-off (`git commit -s`).
- Maintain **zero required external runtime dependencies** in both `bin/cli.js` (Node.js) and `titan_statutory/cli.py` (Python stdlib; optional `cryptography` is used automatically for Ed25519 verification when installed).
- All changes MUST pass zero-warning checks (`node --throw-deprecation --check bin/cli.js`, `python3 -W error -m py_compile`), CodeQL SAST, and FSFE REUSE 3.3 lint.

## Test Policy
- Every major new feature, flag, protocol change, or bug fix **MUST** include corresponding automated tests added to both `tests/cli.test.js` (Node.js) and `tests/test_cli.py` (Python) before merge.
- Pull requests that reduce coverage or skip regression tests for fixed bugs will not be merged.

## Running Tests Locally
```bash
node --throw-deprecation --check bin/cli.js
node --throw-deprecation --test tests/cli.test.js
python3 -W error -m py_compile titan_statutory/cli.py tests/test_cli.py
PYTHONPATH=. python3 -W error -m unittest discover -s tests -v
```

## Security Issues
Do NOT open a public issue for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) to submit a private GitHub Security Advisory.
