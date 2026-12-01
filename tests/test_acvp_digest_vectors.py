# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
# SPDX-License-Identifier: MIT
"""Offline NIST FIPS 180-4 / ACVP-format SHA-256 and canonical JSON determinism tests."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

VECTORS_PATH = Path(__file__).resolve().parent / "vectors" / "fips180_4_sha256_vectors.json"


class TestAcvpDigestVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    def test_fips180_4_sha256_exact(self) -> None:
        for vec in self.vectors["sha256_fips180_4_vectors"]:
            with self.subTest(vector=vec["id"]):
                got = hashlib.sha256(vec["msg_utf8"].encode("utf-8")).hexdigest()
                self.assertEqual(got, vec["expected_sha256"])

    def test_canonical_json_key_order_digest_invariance(self) -> None:
        a = {"z": 1, "a": {"k2": "v2", "k1": "v1"}, "m": [1, 2, 3]}
        b = {"m": [1, 2, 3], "a": {"k1": "v1", "k2": "v2"}, "z": 1}
        ca = json.dumps(a, sort_keys=True, separators=(",", ":")).encode("utf-8")
        cb = json.dumps(b, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(ca, cb)
        self.assertEqual(hashlib.sha256(ca).hexdigest(), hashlib.sha256(cb).hexdigest())


if __name__ == "__main__":
    unittest.main()
