#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT

export PYTHONPATH="$SRC/titan-statutory-cli"
compile_python_fuzzer "$SRC/titan-statutory-cli/.clusterfuzzlite/fuzz_cli.py" --hidden-import=titan_statutory.cli

if [ -d "$SRC/titan-statutory-cli/.clusterfuzzlite/corpus" ]; then
  zip -j "$OUT/fuzz_cli_seed_corpus.zip" "$SRC/titan-statutory-cli/.clusterfuzzlite/corpus"/*
fi
