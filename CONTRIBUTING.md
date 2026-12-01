# Contributing to TITAN Statutory Gate CLI

Thank you for your interest in contributing to `titan-statutory-cli`.

## Requirements
- All commits MUST include a Developer Certificate of Origin sign-off (`git commit -s`).
- Maintain **zero external runtime dependencies** in both `bin/cli.js` (Node.js) and `titan_statutory/cli.py` (Python stdlib).
- All changes MUST pass `node --check bin/cli.js`, `python3 -m unittest discover -s tests -v`, CodeQL SAST, and FSFE REUSE 3.3 lint.

## Running Tests Locally
```bash
node --check bin/cli.js
node bin/cli.js --version
python3 -m unittest discover -s tests -v
```

## Security Issues
Do NOT open a public issue for security vulnerabilities. Follow [SECURITY.md](SECURITY.md).
