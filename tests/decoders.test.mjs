import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const require = createRequire(import.meta.url);
const D = require("../app/decoders.js");
const S = JSON.parse(readFileSync(new URL("../data/samples.json", import.meta.url), "utf8"));

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const sha = (bytes) => createHash("sha256").update(Buffer.from(bytes)).digest("hex");

test("rc4 matches the RFC 6229-style test vector", () => {
  assert.equal(hex(D.rc4(D.ascii("Key"), D.ascii("Plaintext"))), "bbf316e8d940af0ad3");
  assert.equal(hex(D.rc4(D.ascii("Wiki"), D.ascii("pedia"))), "1021bf0420");
});

test("sha256 matches node:crypto", () => {
  const inputs = ["", "abc", "silverfox", "a".repeat(1000), "x".repeat(55), "y".repeat(64)];
  for (const s of inputs) {
    assert.equal(D.sha256(D.ascii(s)), sha(s), `len ${s.length}`);
  }
});

test("host tail: RC4 head decodes to the recorded plaintext head", () => {
  const s = S.host_tail;
  const out = D.decodeHostTail(D.hexToBytes(s.cipher_head_hex), s.key_ascii);
  assert.equal(hex(out.subarray(0, 48)), s.plain_head_hex);
  assert.equal(out.length, s.cipher_head_hex.length / 2);
});

test("image tail: t3t.jpg carrier decodes to the PNG signature", () => {
  const s = S.image_tail;
  const out = D.decodeImageTail(D.hexToBytes(s.cipher_head_hex), s.key);
  assert.equal(hex(out.subarray(0, 48)), s.plain_head_hex);
  assert.equal(hex(out.subarray(0, 8)), "89504e470d0a1a0a");
});

test("image png: second layer decodes to MZ / image.dll head", () => {
  const s = S.image_png;
  const out = D.decodeImageTail(D.hexToBytes(s.cipher_head_hex), s.key);
  assert.equal(hex(out.subarray(0, 48)), s.plain_head_hex);
  assert.equal(hex(out.subarray(0, 4)), "4d5a9000");
});

test("f.dat: DWORD-chain XOR matches the recorded SHA-256 and strings", () => {
  const s = S.fdat;
  const res = D.decodeFdat(D.hexToBytes(s.cipher_hex));
  assert.equal(res.plain.length, s.plain_len);
  assert.equal(sha(res.plain), s.plain_sha256);
  assert.ok(res.strings.some((x) => x.includes("2027mz.oss-cn-hangzhou.aliyuncs.com/ooo.jpg")));
  assert.ok(res.strings.some((x) => x === "XPSPLOG.dll"));
  assert.ok(res.strings.some((x) => x === "image.png"));
  assert.ok(res.strings.some((x) => x === "thumbs.db"));
});

test("gp.dat: RC4 slots decode to the lab URLs", () => {
  const s = S.gp;
  const res = D.decodeGp(D.hexToBytes(s.blob_hex));
  assert.equal(res.marker_len, s.first_byte);
  assert.deepEqual(res.urls, ["https://10.10.10.1:8090/tad", "https://10.10.10.1:8090/tad2"]);
  assert.equal(res.plain.length, 1530);
});

test("gp.dat rejects malformed envelopes", () => {
  const blob = D.hexToBytes(S.gp.blob_hex);
  assert.throws(() => D.decodeGp(blob.subarray(0, 10)), /too short/);
  assert.throws(() => D.decodeGp(blob.subarray(0, blob.length - 1)), /length mismatch/);
  const bad = blob.slice();
  bad[0] = 0xff;
  assert.throws(() => D.decodeGp(bad), /out of range/);
});

test("/tad: body XOR32 matches the recorded SHA-256", () => {
  const s = S.tad;
  const res = D.decodeTad(D.hexToBytes(s.blob_hex));
  assert.equal(res.body.length, s.body_len);
  assert.equal(res.signature.length, s.sig_len);
  assert.equal(sha(res.body), s.body_sha256);
  assert.equal(sha(res.plain), s.plain_sha256);
  assert.equal(hex(res.plain.subarray(0, 64)), s.plain_head_hex);
});

test("ehost: registry value round-trips", () => {
  const s = S.ehost;
  const res = D.decodeEhost(D.hexToBytes(s.blob_hex));
  assert.equal(res.url, s.url_ascii);
  assert.equal(hex(D.encodeEhost(s.url_ascii)), s.blob_hex);
  assert.throws(() => D.decodeEhost(D.hexToBytes("0500000000")), /length mismatch/);
});

test("edge: frame decodes and re-encodes byte-for-byte", () => {
  const s = S.edge;
  const wire = D.hexToBytes(s.frame_hex);
  const frame = D.decodeEdge(wire);
  assert.equal(frame.total, 32);
  assert.equal(frame.declared, 17);
  assert.equal(frame.flag, 1);
  assert.equal(frame.cmd, 0xd5);
  assert.equal(frame.residual, 0);
  const payload = frame.payload;
  assert.equal(hex(D.encodeEdge(payload, 1)), s.frame_hex);
});

test("edge rejects a frame whose magic does not decode to 'hx '", () => {
  const wire = D.hexToBytes(S.edge.frame_hex);
  wire[0] ^= 0x01;
  assert.throws(() => D.decodeEdge(wire), /magic mismatch/);
});
