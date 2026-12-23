/*
 * silverfox-explainer decoders
 *
 * Pure, dependency-free implementations of the decode routines recovered from
 * the SilverFox / ValleyRAT sample chain. They run in the browser (global
 * `SilverFoxDecoders`) and in Node (`module.exports`), and are unit-tested
 * against the real byte samples shipped in data/samples.json.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.SilverFoxDecoders = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var KEY32 = hexToBytes(
    "0cab45c1ce622564c8c22cff925fa44d500d7627209e2f5479154463a9e26d9b"
  );
  var RC4_KEY = ascii("dqNXOIWXKRNcFjR");

  var GP_MIN_MARK = 0x21;
  var GP_MAX_MARK = 0x7e;
  var GP_MIN_LEN = 0x0a;
  var GP_MAX_LEN = 0x96;
  var GP_SLOTS = 6;
  var GP_SLOT_STRIDE = 0xff;
  var GP_SLOT_READ = 0x100;
  var GP_PLAINTEXT_LEN = 1530;
  var RESPONSE_SIG_LEN = 64;

  // ---------------------------------------------------------------- helpers --
  function hexToBytes(hex) {
    var s = String(hex).replace(/[^0-9a-fA-F]/g, "");
    if (s.length % 2 !== 0) throw new Error("hex string must have an even length");
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(s.substr(i * 2, 2), 16);
    }
    return out;
  }

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      out += (bytes[i] >> 4).toString(16) + (bytes[i] & 0x0f).toString(16);
    }
    return out;
  }

  function ascii(str) {
    var out = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
    return out;
  }

  function preview(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i];
      out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
    }
    return out;
  }

  function u32le(bytes, off) {
    return (
      (bytes[off] |
        (bytes[off + 1] << 8) |
        (bytes[off + 2] << 16) |
        (bytes[off + 3] << 24)) >>>
      0
    );
  }

  function rotr(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
  }

  // ---------------------------------------------------------------- sha256 ---
  var SHA_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256(bytes) {
    var H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
      0x1f83d9ab, 0x5be0cd19,
    ]);
    var bitLen = bytes.length * 8;
    var padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    var dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padded.length - 4, bitLen >>> 0, false);
    var W = new Uint32Array(64);
    for (var off = 0; off < padded.length; off += 64) {
      for (var i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (i = 16; i < 64; i++) {
        var s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        var s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + SHA_K[i] + W[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var hex = "";
    for (i = 0; i < 8; i++) hex += ("00000000" + H[i].toString(16)).slice(-8);
    return hex;
  }

  // ---------------------------------------------------------------- rc4 -----
  function rc4(key, data) {
    var S = new Uint8Array(256);
    for (var i = 0; i < 256; i++) S[i] = i;
    var j = 0;
    for (i = 0; i < 256; i++) {
      j = (j + S[i] + key[i % key.length]) & 0xff;
      var t = S[i]; S[i] = S[j]; S[j] = t;
    }
    var out = new Uint8Array(data.length);
    var a = 0, b = 0;
    for (i = 0; i < data.length; i++) {
      a = (a + 1) & 0xff;
      b = (b + S[a]) & 0xff;
      var tmp = S[a]; S[a] = S[b]; S[b] = tmp;
      out[i] = data[i] ^ S[(S[a] + S[b]) & 0xff];
    }
    return out;
  }

  // ---------------------------------------------------------------- decoders -
  /** Host executable tail: RC4 with an ASCII key, CVE-free plaintext or PE. */
  function decodeHostTail(cipher, keyAscii) {
    if (!keyAscii) throw new Error("host tail needs the ASCII RC4 key");
    return rc4(ascii(keyAscii), cipher);
  }

  /** Image tail: rolling XOR, key increments by one per byte. */
  function decodeImageTail(cipher, key) {
    var k = key & 0xff;
    var out = new Uint8Array(cipher.length);
    for (var i = 0; i < cipher.length; i++) {
      out[i] = cipher[i] ^ k;
      k = (k + 1) & 0xff;
    }
    return out;
  }

  /** f.dat: DWORD-chain XOR. key for each 4-byte group = last byte of the
   *  previous *ciphertext* group (first group: 0). A trailing 1–3 bytes are
   *  copied verbatim. Returns the plaintext plus printable runs. */
  function decodeFdat(blob) {
    var n = blob.length - (blob.length % 4);
    var out = new Uint8Array(blob.length);
    var prev = 0;
    for (var off = 0; off < n; off += 4) {
      for (var i = 0; i < 4; i++) out[off + i] = blob[off + i] ^ prev;
      prev = blob[off + 3];
    }
    for (var r = n; r < blob.length; r++) out[r] = blob[r];
    var strings = [];
    var cur = "";
    for (var x = 0; x < out.length; x++) {
      var c = out[x];
      if (c >= 0x20 && c <= 0x7e) {
        cur += String.fromCharCode(c);
      } else {
        if (cur.length >= 4) strings.push(cur);
        cur = "";
      }
    }
    if (cur.length >= 4) strings.push(cur);
    return { plain: out, strings: strings };
  }

  /** gp.dat: [u8 markerLen][marker][1530 B RC4] -> up to 6 URL slots. */
  function decodeGp(blob) {
    if (blob.length < 1 + GP_MIN_LEN + GP_PLAINTEXT_LEN) {
      throw new Error("gp.dat too short");
    }
    var n = blob[0];
    if (n < GP_MIN_LEN || n > GP_MAX_LEN) {
      throw new Error("gp.dat marker length out of range: " + n);
    }
    if (blob.length !== 1 + n + GP_PLAINTEXT_LEN) {
      throw new Error(
        "gp.dat length mismatch: expect " + (1 + n + GP_PLAINTEXT_LEN) + ", got " + blob.length
      );
    }
    for (var i = 1; i <= n; i++) {
      if (blob[i] < GP_MIN_MARK || blob[i] > GP_MAX_MARK) {
        throw new Error("gp.dat marker byte out of range at " + i);
      }
    }
    var plain = rc4(RC4_KEY, blob.subarray(1 + n));
    var urls = [];
    for (var s = 0; s < GP_SLOTS; s++) {
      var start = s * GP_SLOT_STRIDE;
      var chunk = plain.subarray(start, start + GP_SLOT_READ);
      var end = chunk.indexOf(0);
      if (end >= 0) chunk = chunk.subarray(0, end);
      if (!chunk.length) continue;
      var url = preview(chunk);
      if (!/^https?:\/\/\S{8,}$/.test(url)) {
        throw new Error("gp.dat slot " + s + " is not a valid URL");
      }
      urls.push(url);
    }
    return {
      marker_len: n,
      marker_hex: bytesToHex(blob.subarray(1, 1 + n)),
      urls: urls,
      plain: plain,
    };
  }

  /** /tad response: [body][64 B Ed25519 signature], body XOR KEY32. */
  function decodeTad(blob) {
    if (blob.length < RESPONSE_SIG_LEN + 1) {
      throw new Error("tad response too short");
    }
    var body = blob.subarray(0, blob.length - RESPONSE_SIG_LEN);
    var sig = blob.subarray(blob.length - RESPONSE_SIG_LEN);
    var plain = new Uint8Array(body.length);
    for (var i = 0; i < body.length; i++) plain[i] = body[i] ^ KEY32[i % 32];
    return {
      body: body,
      signature: sig,
      plain: plain,
      body_sha256: sha256(body),
    };
  }

  /** ehost registry value: [u32 len][XOR(url, KEY32) len]. */
  function decodeEhost(blob) {
    if (blob.length < 5) throw new Error("ehost value too short");
    var len = u32le(blob, 0);
    if (len < 1 || len > 255 || blob.length !== 4 + len) {
      throw new Error("ehost length mismatch");
    }
    var out = "";
    for (var i = 0; i < len; i++) {
      out += String.fromCharCode(blob[4 + i] ^ KEY32[i % 32]);
    }
    return { url: out, len: len };
  }

  function encodeEhost(url) {
    var raw = ascii(url);
    var out = new Uint8Array(4 + raw.length);
    out[0] = raw.length & 0xff;
    out[1] = (raw.length >> 8) & 0xff;
    for (var i = 0; i < raw.length; i++) out[4 + i] = raw[i] ^ KEY32[i % 32];
    return out;
  }

  /** Edge framer: every byte b -> ((b ^ 0xFC) + 0x31) & 0xFF on the wire. */
  function edgeDecodeByte(b) {
    return ((b + 0xcf) & 0xff) ^ 0xfc;
  }
  function edgeEncodeByte(b) {
    return ((b ^ 0xfc) + 0x31) & 0xff;
  }

  function encodeEdge(payload, flag) {
    if (flag === undefined) flag = 1;
    var frame = new Uint8Array(15 + payload.length);
    frame.set([0x68, 0x78, 0x20], 0); // "hx "
    var dv = new DataView(frame.buffer);
    dv.setUint32(3, 15 + payload.length, true);
    dv.setUint32(7, payload.length, true);
    dv.setUint32(11, flag, true);
    frame.set(payload, 15);
    for (var i = 0; i < frame.length; i++) frame[i] = edgeEncodeByte(frame[i]);
    return frame;
  }

  function decodeEdge(wire) {
    var plain = new Uint8Array(wire.length);
    for (var i = 0; i < wire.length; i++) plain[i] = edgeDecodeByte(wire[i]);
    if (plain.length < 15) throw new Error("edge frame too short");
    if (plain[0] !== 0x68 || plain[1] !== 0x78 || plain[2] !== 0x20) {
      throw new Error("edge magic mismatch (expect 'hx ')");
    }
    var dv = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
    var total = dv.getUint32(3, true);
    var declared = dv.getUint32(7, true);
    var flag = dv.getUint32(11, true);
    var payload = plain.subarray(15, 15 + declared);
    return {
      total: total,
      declared: declared,
      flag: flag,
      payload: payload,
      cmd: payload.length ? payload[0] : null,
      residual: plain.length - 15 - payload.length,
    };
  }

  return {
    KEY32: KEY32,
    RC4_KEY: RC4_KEY,
    hexToBytes: hexToBytes,
    bytesToHex: bytesToHex,
    ascii: ascii,
    preview: preview,
    sha256: sha256,
    rc4: rc4,
    decodeHostTail: decodeHostTail,
    decodeImageTail: decodeImageTail,
    decodeFdat: decodeFdat,
    decodeGp: decodeGp,
    decodeTad: decodeTad,
    decodeEhost: decodeEhost,
    encodeEhost: encodeEhost,
    encodeEdge: encodeEdge,
    decodeEdge: decodeEdge,
  };
});
