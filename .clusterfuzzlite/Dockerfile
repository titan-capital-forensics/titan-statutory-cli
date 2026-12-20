# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT

FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:febf673cdf02b4bce82d4fcc62e3fefcb3a8699e120f89ed65337a7c47782daa
RUN groupadd -r fuzz && useradd -r -g fuzz fuzz \
  && mkdir -p "$SRC/titan-statutory-cli/.clusterfuzzlite" "$OUT" "$WORK" \
  && chown -R fuzz:fuzz "$OUT" "$WORK"
COPY titan_statutory/ $SRC/titan-statutory-cli/titan_statutory/
COPY .clusterfuzzlite/fuzz_cli.py .clusterfuzzlite/build.sh $SRC/titan-statutory-cli/.clusterfuzzlite/
COPY .clusterfuzzlite/corpus/ $SRC/titan-statutory-cli/.clusterfuzzlite/corpus/
COPY .clusterfuzzlite/build.sh $SRC/
WORKDIR $SRC/titan-statutory-cli
# ClusterFuzzLite compile writes /usr/lib/libFuzzingEngine.a and requires root in this ephemeral builder image; fuzzers execute in base-runner.
