# SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
# SPDX-License-Identifier: MIT

import base64
import io
import json
import unittest
from contextlib import redirect_stdout
from titan_statutory import cli

class TestTitanStatutoryCLI(unittest.TestCase):
    def test_version_and_catalog(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(['--version'])
        self.assertEqual(rc, 0)
        self.assertIn('0.2.1', buf.getvalue())
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli.main(['catalog'])
        self.assertEqual(rc2, 0)
        self.assertTrue(len(buf2.getvalue()) > 50)

    def test_reject_nonfinite_json_constants(self):
        with self.assertRaises(ValueError):
            json.loads('{"x": NaN}', parse_constant=cli._reject_json_constant)
        with self.assertRaises(ValueError):
            json.loads('{"x": Infinity}', parse_constant=cli._reject_json_constant)

    def test_validate_endpoint_blocks_invalid_scheme(self):
        ep = cli.validate_endpoint('https://titancapitalforensics.com/mcp')
        self.assertEqual(ep.scheme, 'https')
        with self.assertRaises(Exception):
            cli.validate_endpoint('file:///etc/passwd')
        with self.assertRaises(Exception):
            cli.validate_endpoint('javascript:alert(1)')

    def test_ed25519_rfc8032_vector1_and_tamper_rejection(self):
        # RFC 8032 Section 7.1 TEST 1 (empty message), strict base64 API
        pk_raw = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        sig_raw = bytes.fromhex(
            'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
            '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'
        )
        pk_b64 = base64.b64encode(pk_raw).decode('ascii')
        sig_b64 = base64.b64encode(sig_raw).decode('ascii')
        self.assertTrue(cli.verify_ed25519(b'', sig_b64, pk_b64))
        bad_sig = bytearray(sig_raw)
        bad_sig[0] ^= 0x01
        self.assertFalse(cli.verify_ed25519(b'', base64.b64encode(bytes(bad_sig)).decode('ascii'), pk_b64))
        self.assertFalse(cli.verify_ed25519(b'tampered', sig_b64, pk_b64))

    def test_parse_bounded_numeric_and_hs_code(self):
        self.assertEqual(cli.parse_bounded_int('--days', '15', 0, 365), 15)
        with self.assertRaises(Exception):
            cli.parse_bounded_int('--days', '999', 0, 365)
        self.assertEqual(cli.validate_hs_cn_code('72081000'), '72081000')
        with self.assertRaises(Exception):
            cli.validate_hs_cn_code('INVALID!')


    def test_ed25519_rejects_malleable_high_s_and_bad_base64(self):
        pk_raw = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        sig_raw = bytearray(bytes.fromhex(
            'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
            '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'
        ))
        sig_raw[32:] = b'\xff' * 32
        pk_b64 = base64.b64encode(pk_raw).decode('ascii')
        self.assertFalse(cli.verify_ed25519(b'', base64.b64encode(bytes(sig_raw)).decode('ascii'), pk_b64))
        self.assertFalse(cli.verify_ed25519(b'', 'not-valid-b64', pk_b64))

    def test_validate_endpoint_blocks_non_loopback_http(self):
        loop = cli.validate_endpoint('http://127.0.0.1:8080/mcp')
        self.assertEqual(loop.scheme, 'http')
        with self.assertRaises(Exception):
            cli.validate_endpoint('http://example.com/mcp')

if __name__ == '__main__':
    unittest.main()
