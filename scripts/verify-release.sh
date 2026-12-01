#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
#
# SPDX-License-Identifier: MIT
#
# Hardened clean-room release verification script for the Cryptographic Custodian role.
# Security properties:
#   - Zero disk extraction of untrusted release tarballs (in-memory Python tarfile comparison
#     blocks tar-slip, absolute paths, '..' traversal, device/FIFO files, and symlink escapes).
#   - Strict checksum parser requiring exact 64-hex SHA-256 and exact filename match.
#   - End-anchored Sigstore OIDC certificate identity regex (^...$) verifying BOTH the archive
#     and checksum manifest bundles.
#   - Honest SLSA verification reporting: runs full cryptographic `slsa-verifier` when installed
#     (or enforced via --require-slsa-verifier); otherwise explicitly labels DSSE inspection as
#     `subject_digest_only_unverified_signature`.
#   - Supports fully air-gapped verification via `--local-dir <DIR>` (zero network calls).

set -euo pipefail

REPO="titan-capital-forensics/titan-statutory-cli"
SUMS_FILE="SHA256SUMS.txt"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

TAG=""
SIGN_KEY=""
LOCAL_DIR=""
REQUIRE_SIGNED_TAG="0"
REQUIRE_COSIGN="0"
REQUIRE_SLSA_VERIFIER="0"
OUT_DIR="."

usage() {
  cat <<USAGE
Usage: $0 <TAG> [OPTIONS]

Options:
  --local-dir <DIR>        Verify pre-downloaded release artifacts offline (disables curl)
  --out-dir <DIR>          Directory to write attestation receipt (default: .)
  --sign <GPG_KEY_ID>      Create detached OpenPGP .asc signature over the attestation
  --require-signed-tag     Fail unless git tag signature verifies locally
  --require-cosign         Fail unless cosign is installed and verifies BOTH bundles
  --require-slsa-verifier  Fail unless slsa-verifier cryptographically verifies .intoto.jsonl
  -h, --help               Show this help
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --local-dir) LOCAL_DIR="${2:?--local-dir requires a directory path}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:?--out-dir requires a directory path}"; shift 2 ;;
    --sign) SIGN_KEY="${2:?--sign requires a GPG key ID or fingerprint}"; shift 2 ;;
    --require-signed-tag) REQUIRE_SIGNED_TAG="1"; shift ;;
    --require-cosign) REQUIRE_COSIGN="1"; shift ;;
    --require-slsa-verifier) REQUIRE_SLSA_VERIFIER="1"; shift ;;
    -*) echo "ERROR: Unknown flag: $1" >&2; usage >&2; exit 2 ;;
    *)
      if [[ -z "$TAG" ]]; then TAG="$1"; else echo "ERROR: Unexpected argument: $1" >&2; exit 2; fi
      shift ;;
  esac
done

if [[ -z "$TAG" ]]; then
  echo "ERROR: Release tag is required." >&2
  usage >&2
  exit 2
fi

if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "ERROR: Tag '$TAG' does not match SemVer pattern vX.Y.Z." >&2
  exit 2
fi

for bin in git python3 mktemp; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: Missing required tool: $bin" >&2; exit 1; }
done

if [[ -z "$LOCAL_DIR" ]]; then
  command -v curl >/dev/null 2>&1 || { echo "ERROR: curl is required unless --local-dir is used." >&2; exit 1; }
fi

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || true)"
if [[ -z "$REPO_ROOT" ]]; then
  echo "ERROR: Run this script inside a local git clone of $REPO." >&2
  exit 1
fi

if ! git -C "$REPO_ROOT" rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [[ -n "$LOCAL_DIR" ]]; then
    echo "ERROR: Tag $TAG not found locally and --local-dir forbids network fetches." >&2
    exit 1
  fi
  echo "INFO: Tag $TAG not found locally; fetching tags from origin..."
  git -C "$REPO_ROOT" fetch --tags origin
fi

COMMIT_SHA="$(git -C "$REPO_ROOT" rev-list -n 1 "$TAG")"
echo "[1/5] Git Tag Resolution: $TAG -> $COMMIT_SHA"

TAG_SIG_STATUS="unsigned_or_unverified"
if git -C "$REPO_ROOT" tag -v "$TAG" >/dev/null 2>&1; then
  TAG_SIG_STATUS="verified"
  echo "      Tag signature: VERIFIED"
else
  if [[ "$REQUIRE_SIGNED_TAG" == "1" ]]; then
    echo "ERROR: Tag $TAG failed git tag signature verification (--require-signed-tag)." >&2
    exit 1
  fi
  echo "      Tag signature: NOT VERIFIED (lightweight tag or signer key not imported locally)"
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/verify-release.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

ARCHIVE="${TAG}-source.tar.gz"
FILES=(
  "$ARCHIVE"
  "$SUMS_FILE"
  "${ARCHIVE}.sigstore.json"
  "${SUMS_FILE}.sigstore.json"
  "${ARCHIVE}.intoto.jsonl"
)

if [[ -n "$LOCAL_DIR" ]]; then
  echo "[2/5] Loading release artifacts offline from $LOCAL_DIR..."
  for f in "${FILES[@]}"; do
    [[ -f "${LOCAL_DIR}/${f}" ]] || { echo "ERROR: Missing offline artifact: ${LOCAL_DIR}/${f}" >&2; exit 1; }
    cp "${LOCAL_DIR}/${f}" "${WORKDIR}/${f}"
  done
else
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  echo "[2/5] Downloading release artifacts from $BASE_URL..."
  for f in "${FILES[@]}"; do
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 "${BASE_URL}/${f}" -o "${WORKDIR}/${f}"
  done
fi

# Strict SHA-256 checksum manifest validation (stdlib python3, zero whitespace injection)
ACTUAL_SHA="$(python3 - "${WORKDIR}/${SUMS_FILE}" "${WORKDIR}/${ARCHIVE}" "$ARCHIVE" <<'PYSHA'
import hashlib, re, sys
sums_path, archive_path, archive_name = sys.argv[1], sys.argv[2], sys.argv[3]
pattern = re.compile(r"^([0-9a-f]{64}) [ *](.+)$")
matches = []
with open(sums_path, "r", encoding="utf-8") as fh:
    for lineno, raw in enumerate(fh, 1):
        line = raw.rstrip("\r\n")
        if not line:
            continue
        m = pattern.match(line)
        if not m:
            sys.stderr.write(f"ERROR: Malformed checksum line {lineno} in {sums_path}\n")
            sys.exit(1)
        if m.group(2) == archive_name:
            matches.append(m.group(1))
if len(matches) != 1:
    sys.stderr.write(f"ERROR: Expected exactly 1 checksum entry for {archive_name}, found {len(matches)}\n")
    sys.exit(1)
h = hashlib.sha256()
with open(archive_path, "rb") as af:
    for chunk in iter(lambda: af.read(65536), b""):
        h.update(chunk)
actual = h.hexdigest()
if actual != matches[0]:
    sys.stderr.write(f"ERROR: SHA-256 mismatch (expected={matches[0]} actual={actual})\n")
    sys.exit(1)
print(actual)
PYSHA
)"
echo "      SHA-256 ($ARCHIVE): $ACTUAL_SHA [MATCHES $SUMS_FILE]"

echo "[3/5] Verifying bit-for-bit source tree parity IN MEMORY (zero disk extraction / tar-slip safe)..."
git -C "$REPO_ROOT" archive --format=tar --prefix="release-${TAG}/" "$TAG" -o "${WORKDIR}/git.tar"

PARITY_OUT="$(python3 - "${WORKDIR}/git.tar" "${WORKDIR}/${ARCHIVE}" "release-${TAG}/" <<'PYTAR'
import hashlib, posixpath, sys, tarfile

git_tar_path, rel_tgz_path, expected_prefix = sys.argv[1], sys.argv[2], sys.argv[3]

def read_tar_manifest(path, mode):
    entries = {}
    with tarfile.open(path, mode) as tf:
        for m in tf.getmembers():
            name = m.name
            if name.startswith("/") or "\x00" in name:
                sys.stderr.write(f"ERROR: Forbidden absolute/NUL path in archive: {name!r}\n")
                sys.exit(1)
            parts = name.split("/")
            if ".." in parts:
                sys.stderr.write(f"ERROR: Path traversal '..' detected in archive: {name!r}\n")
                sys.exit(1)
            if m.isdev() or m.isfifo():
                sys.stderr.write(f"ERROR: Forbidden special device/FIFO entry in archive: {name!r}\n")
                sys.exit(1)
            if m.isdir():
                continue
            if not name.startswith(expected_prefix):
                sys.stderr.write(f"ERROR: Archive entry outside expected prefix {expected_prefix}: {name!r}\n")
                sys.exit(1)
            if m.issym() or m.islnk():
                target = m.linkname
                if target.startswith("/") or ".." in target.split("/"):
                    sys.stderr.write(f"ERROR: Unsafe link target in archive: {name!r} -> {target!r}\n")
                    sys.exit(1)
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
                if not resolved.startswith(expected_prefix.rstrip("/")):
                    sys.stderr.write(f"ERROR: Escaping link target in archive: {name!r} -> {target!r}\n")
                    sys.exit(1)
                entries[name] = ("LINK", target)
            elif m.isfile():
                fh = tf.extractfile(m)
                h = hashlib.sha256()
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
                entries[name] = ("FILE", h.hexdigest())
            else:
                sys.stderr.write(f"ERROR: Unsupported tar entry type for {name!r}\n")
                sys.exit(1)
    return entries

git_m = read_tar_manifest(git_tar_path, "r:")
rel_m = read_tar_manifest(rel_tgz_path, "r:gz")
if git_m != rel_m:
    only_git = sorted(set(git_m) - set(rel_m))
    only_rel = sorted(set(rel_m) - set(git_m))
    diff_vals = sorted(k for k in (set(git_m) & set(rel_m)) if git_m[k] != rel_m[k])
    sys.stderr.write(f"ERROR: Source tree mismatch! only_git={only_git[:5]} only_rel={only_rel[:5]} diff={diff_vals[:5]}\n")
    sys.exit(1)

manifest_lines = "\n".join(f"{v[0]}:{v[1]}  {k}" for k, v in sorted(git_m.items())) + "\n"
tree_sha = hashlib.sha256(manifest_lines.encode("utf-8")).hexdigest()
print(f"{len(git_m)} {tree_sha}")
PYTAR
)"
FILE_COUNT="$(printf '%s' "$PARITY_OUT" | awk '{print $1}')"
TREE_SHA="$(printf '%s' "$PARITY_OUT" | awk '{print $2}')"
echo "      Source tree parity: 100% IDENTICAL ($FILE_COUNT files, manifest SHA-256: $TREE_SHA)"

echo "[4/5] Verifying SLSA Build L3 provenance (.intoto.jsonl)..."
SLSA_STATUS="subject_digest_only_unverified_signature"
python3 - "${WORKDIR}/${ARCHIVE}.intoto.jsonl" "$ACTUAL_SHA" "$ARCHIVE" <<'PYSLSA'
import base64, json, sys
path, expected_sha, expected_name = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8") as fh:
    first_line = next(line for line in fh if line.strip())
doc = json.loads(first_line)
envelope = doc.get("dsseEnvelope") or doc
if "payload" not in envelope:
    sys.stderr.write("ERROR: Provenance file missing DSSE payload.\n")
    sys.exit(1)
payload = json.loads(base64.b64decode(envelope["payload"]).decode("utf-8"))
subjects = payload.get("subject") or []
matched = any(
    s.get("name") == expected_name and (s.get("digest") or {}).get("sha256") == expected_sha
    for s in subjects
)
if not matched:
    sys.stderr.write(f"ERROR: SLSA provenance subject mismatch for {expected_name} ({expected_sha})\n")
    sys.exit(1)
print(f"      SLSA DSSE payload subject match: OK (predicateType={payload.get('predicateType')})")
PYSLSA

if command -v slsa-verifier >/dev/null 2>&1; then
  slsa-verifier verify-artifact "${WORKDIR}/${ARCHIVE}" \
    --provenance-path "${WORKDIR}/${ARCHIVE}.intoto.jsonl" \
    --source-uri "github.com/${REPO}" >/dev/null
  SLSA_STATUS="verified_cryptographic_slsa_verifier"
  echo "      SLSA cryptographic verification (slsa-verifier): VERIFIED"
else
  if [[ "$REQUIRE_SLSA_VERIFIER" == "1" ]]; then
    echo "ERROR: slsa-verifier is not installed (--require-slsa-verifier)." >&2
    exit 1
  fi
  echo "      INFO: slsa-verifier not installed; cryptographic DSSE signature NOT verified (install slsa-verifier or pass --require-slsa-verifier for full SLSA L3 cryptographic verification)"
fi

echo "[5/5] Verifying Sigstore Cosign bundles (.sigstore.json)..."
ESCAPED_TAG="$(printf '%s' "$TAG" | sed 's/[.[\*^$+?(){}|\\]/\\&/g')"
CERT_ID_REGEX="^https://github\.com/titan-capital-forensics/titan-statutory-cli/\.github/workflows/sign-release\.yml@(refs/tags/${ESCAPED_TAG}|refs/heads/main)\$"

COSIGN_STATUS="skipped_no_cosign"
if command -v cosign >/dev/null 2>&1; then
  cosign verify-blob \
    --bundle "${WORKDIR}/${ARCHIVE}.sigstore.json" \
    --certificate-oidc-issuer "$OIDC_ISSUER" \
    --certificate-identity-regexp "$CERT_ID_REGEX" \
    "${WORKDIR}/${ARCHIVE}" >/dev/null
  cosign verify-blob \
    --bundle "${WORKDIR}/${SUMS_FILE}.sigstore.json" \
    --certificate-oidc-issuer "$OIDC_ISSUER" \
    --certificate-identity-regexp "$CERT_ID_REGEX" \
    "${WORKDIR}/${SUMS_FILE}" >/dev/null
  COSIGN_STATUS="verified_archive_and_checksums"
  echo "      Sigstore Cosign bundles (archive + $SUMS_FILE): VERIFIED (strict end-anchored OIDC identity)"
else
  if [[ "$REQUIRE_COSIGN" == "1" ]]; then
    echo "ERROR: cosign binary not installed (--require-cosign)." >&2
    exit 1
  fi
  echo "      WARN: cosign not installed; skipped keyless Sigstore bundle verification"
fi

mkdir -p "$OUT_DIR"
ATTEST_FILE="${OUT_DIR}/${TAG}-custodian-attestation.txt"
UTC_NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat <<ATTEST > "$ATTEST_FILE"
Repository: $REPO
Release-Tag: $TAG
Git-Commit: $COMMIT_SHA
Git-Tag-Signature: $TAG_SIG_STATUS
Release-Archive: $ARCHIVE
Archive-SHA256: $ACTUAL_SHA
Checksums-File: $SUMS_FILE
Source-Tree-Files: $FILE_COUNT
Source-Tree-Manifest-SHA256: $TREE_SHA
Source-Tree-Method: in_memory_tarfile_zero_extraction
SLSA-Provenance: $SLSA_STATUS
Sigstore-Cosign: $COSIGN_STATUS
OIDC-Identity-Regex: $CERT_ID_REGEX
Verified-At-UTC: $UTC_NOW
ATTEST

echo ""
echo "Attestation written to: $ATTEST_FILE"

if [[ -n "$SIGN_KEY" ]]; then
  command -v gpg >/dev/null 2>&1 || { echo "ERROR: gpg is required for --sign." >&2; exit 1; }
  gpg --armor --detach-sign --local-user "$SIGN_KEY" --output "${ATTEST_FILE}.asc" "$ATTEST_FILE"
  echo "Detached OpenPGP custodian co-signature written to: ${ATTEST_FILE}.asc"
fi
