# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT

class TitanStatutoryCli < Formula
  include Language::Python::Virtualenv

  desc "Zero-dependency statutory applicability diagnostics CLI"
  homepage "https://titancapitalforensics.com"
  url "https://github.com/titan-capital-forensics/titan-statutory-cli/archive/refs/tags/v0.2.1.tar.gz"
  sha256 "af48e8ce115bd3cbb6c138a246151b10f5048e6c8a43c51b4e2a342a9d79c30b"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "0.2.1", shell_output("#{bin}/titan-statutory --version")
  end
end
