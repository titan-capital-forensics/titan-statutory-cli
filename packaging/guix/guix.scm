;; SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
 ;;
 ;; SPDX-License-Identifier: MIT
 ;;
 ;; Experimental GNU Guix package definition for titan-statutory-gate.
 ;; Syntax-validated in CI; zero third-party Python runtime dependencies.

(use-modules (guix packages)
             (guix download)
             (guix build-system pyproject)
             ((guix licenses) #:prefix license:)
             (gnu packages python-build))

(define-public python-titan-statutory-gate
  (package
    (name "python-titan-statutory-gate")
    (version "0.2.1")
    (source
      (origin
        (method url-fetch)
        (uri (string-append
               "https://github.com/titan-capital-forensics/titan-statutory-cli/archive/refs/tags/v"
               version ".tar.gz"))
        (sha256
          (base32 "02y3g6fjld1a9qdwahwadj709x8h3cald8iqq6vcplsv277fhj5g"))))
    (build-system pyproject-build-system)
    (native-inputs (list python-setuptools python-wheel))
    (home-page "https://titancapitalforensics.com")
    (synopsis "Zero-dependency statutory applicability diagnostics CLI")
    (description
      "TITAN Statutory Gate CLI provides zero-dependency statutory applicability
diagnostics and pure-Python RFC 8032 Ed25519 signature verification for US, EU,
and UAE compliance workflows.")
    (license license:expat)))

python-titan-statutory-gate
