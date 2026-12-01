// SPDX-FileCopyrightText: 2026 TITAN Capital Forensics LLC
//
// SPDX-License-Identifier: MIT

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");
const cli = require("../bin/cli.js");

const CLI_PATH = path.join(__dirname, "..", "bin", "cli.js");

test("CLI --version and catalog exit cleanly with deterministic output", () => {
  const v = spawnSync(process.execPath, ["--throw-deprecation", CLI_PATH, "--version"], { encoding: "utf8" });
  assert.equal(v.status, 0);
  assert.match(v.stdout, /0\.2\.1/);

  const cat = spawnSync(process.execPath, ["--throw-deprecation", CLI_PATH, "catalog", "--json"], { encoding: "utf8" });
  assert.equal(cat.status, 0);
  const parsed = JSON.parse(cat.stdout);
  assert.ok(Array.isArray(parsed.tools) && parsed.tools.length >= 5);
});

test("CLI returns deterministic exit code 2 on invalid arguments", () => {
  const bad = spawnSync(process.execPath, ["--throw-deprecation", CLI_PATH, "nonexistent-subcommand"], { encoding: "utf8" });
  assert.equal(bad.status, 2);
});

test("Ed25519 RFC 8032 vector 1 passes and rejects bit-flip, message tamper, and S>=L malleability", () => {
  const pkRaw = Buffer.from("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex");
  const sigRaw = Buffer.from(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    "hex"
  );
  const pkB64 = pkRaw.toString("base64");
  const sigB64 = sigRaw.toString("base64");

  assert.equal(cli.verifyEd25519(Buffer.alloc(0), sigB64, pkB64), true);

  const flipped = Buffer.from(sigRaw);
  flipped[0] ^= 0x01;
  assert.equal(cli.verifyEd25519(Buffer.alloc(0), flipped.toString("base64"), pkB64), false);
  assert.equal(cli.verifyEd25519(Buffer.from("tampered", "utf8"), sigB64, pkB64), false);

  // Non-canonical S >= L malleability test (set all S bytes to 0xff)
  const malleable = Buffer.from(sigRaw);
  malleable.fill(0xff, 32, 64);
  assert.equal(cli.verifyEd25519(Buffer.alloc(0), malleable.toString("base64"), pkB64), false);
  assert.equal(cli.verifyEd25519(Buffer.alloc(0), "not-valid-base64", pkB64), false);
});

test("validateEndpoint enforces HTTPS for non-loopback hosts and blocks unsafe schemes", () => {
  const ok = cli.validateEndpoint("https://mcp.titancapitalforensics.com/mcp");
  assert.equal(ok.protocol, "https:");
  const loop = cli.validateEndpoint("http://127.0.0.1:8080/mcp");
  assert.equal(loop.protocol, "http:");

  assert.throws(() => cli.validateEndpoint("http://example.com/mcp"));
  assert.throws(() => cli.validateEndpoint("file:///etc/passwd"));
  assert.throws(() => cli.validateEndpoint("javascript:alert(1)"));
});
