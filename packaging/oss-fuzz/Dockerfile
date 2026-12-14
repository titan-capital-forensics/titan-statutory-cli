# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT

FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:febf673cdf02b4bce82d4fcc62e3fefcb3a8699e120f89ed65337a7c47782daa
RUN groupadd -r fuzz && useradd -r -g fuzz fuzz \
  && git clone --depth 1 https://github.com/titan-capital-forensics/titan-statutory-cli.git $SRC/titan-statutory-cli \
  && mkdir -p "$OUT" "$WORK" \
  && chown -R fuzz:fuzz "$SRC" "$OUT" "$WORK"
WORKDIR $SRC/titan-statutory-cli
COPY --chown=fuzz:fuzz build.sh $SRC/
USER fuzz
