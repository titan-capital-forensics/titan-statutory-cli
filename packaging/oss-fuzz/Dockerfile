# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT

FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:febf673cdf02b4bce82d4fcc62e3fefcb3a8699e120f89ed65337a7c47782daa
RUN git clone --depth 1 https://github.com/titan-capital-forensics/titan-statutory-cli.git $SRC/titan-statutory-cli
WORKDIR $SRC/titan-statutory-cli
COPY build.sh $SRC/
