# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT

FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:febf673cdf02b4bce82d4fcc62e3fefcb3a8699e120f89ed65337a7c47782daa
RUN groupadd -r fuzz && useradd -r -g fuzz fuzz \
  && mkdir -p "$SRC/titan-statutory-cli/.clusterfuzzlite" "$OUT" "$WORK"
COPY --chown=fuzz:fuzz titan_statutory/ $SRC/titan-statutory-cli/titan_statutory/
COPY --chown=fuzz:fuzz .clusterfuzzlite/fuzz_cli.py .clusterfuzzlite/build.sh $SRC/titan-statutory-cli/.clusterfuzzlite/
COPY --chown=fuzz:fuzz .clusterfuzzlite/corpus/ $SRC/titan-statutory-cli/.clusterfuzzlite/corpus/
COPY --chown=fuzz:fuzz .clusterfuzzlite/build.sh $SRC/
RUN chown -R fuzz:fuzz "$SRC" "$OUT" "$WORK"
WORKDIR $SRC/titan-statutory-cli
USER fuzz
