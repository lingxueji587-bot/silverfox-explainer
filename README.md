# silverfox-explainer

[![CI](https://github.com/lingxueji587-bot/silverfox-explainer/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/silverfox-explainer/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

A single-page, interactive **anatomy of the SilverFox / ValleyRAT loader chain**:
8 stages, 7 byte-level decoders that run in the browser, real sample bytes
embedded in the page, fully offline.

Open **[docs/index.html](docs/index.html)** in any browser — no server, no
network, no dependencies.

## What the page shows

Pick a stage on the left; the panel explains it and, where applicable, lets you
edit the hex sample and re-run the decoder live.

| # | Stage | Decoder / evidence |
|---|---|---|
| 1 | Delivery chain (SEO clone → zip → `dpr8q2.exe`) | evidence list: domains, OSS paths, hashes |
| 2 | Host tail of `dpr8q2.exe` (marker + 5,640 B) | RC4 with ASCII key `NYGpuKKiU7?[0kt` |
| 3 | Image carrier `t3t.jpg` → `image.png` → `image.dll` | last 5 B `[u32 offset][u8 key]`, rolling XOR |
| 4 | String table `f.dat` (879 B) | DWORD-chain XOR → OSS URLs, file names, paths |
| 5 | Endpoint list `gp.dat` (1,593 B) | RC4, 6 URL slots at stride `0xFF` |
| 6 | `HKCU\Software\Micrkusite\ehost…ehost5` | `[u32 len][XOR(url, KEY32)]` |
| 7 | `/tad` response (768 B) | XOR32 on the body, 64 B Ed25519 signature |
| 8 | Edge frames (`hx ` header, 15 B) | `((b ^ 0xFC) + 0x31) & 0xFF`, re-encode round-trip |

Below the stages there is a compact evidence section: driver / service
(`TCLService` → `ranchserv.jpg`), 9 IOCTLs, scheduled tasks, Run keys,
`Micrkusite` values, AV target-list size, and the victim count (aggregate only).

## Quick start

```bash
# just open it
start docs\index.html            # or click it in a file manager

# rebuild data/chain.json + docs/index.html after editing tools/build.py or app/*
python tools/build.py
python tools/build.py --check    # CI-style freshness check

# tests
node --test tests/decoders.test.mjs                # 12 decoder tests on the real byte samples
python -m unittest discover -s tests   # build / schema / single-file checks
```

## Repository layout

| Path | Description |
|---|---|
| `docs/index.html` | Generated single-file page (all data + decoders inlined) |
| `app/decoders.js` | Pure decoder library (browser global + CommonJS) |
| `app/explain.js` | Page logic: navigation, hex input, result rendering |
| `tools/build.py` | Stage definitions + HTML template → writes `data/chain.json`, `docs/index.html` |
| `data/samples.json` | Real byte samples (hex) extracted from the lab artifacts |
| `data/chain.json` | Generated stage metadata (committed) |
| `tests/decoders.test.mjs` | Node tests: RC4 vector, SHA-256 vs `node:crypto`, all decoders |
| `tests/test_build.py` | Python tests: `--check`, schema, single-file page, decoder names |

## Samples

`data/samples.json` holds only the byte slices the decoders need: a 96 B
ciphertext head for the host tail, a 64 B head for each image layer, the full
879 B `f.dat`, the full 1,593 B `gp_test.bin`, the full 768 B `/tad` response,
and formatted samples for `ehost` / Edge. No PE binaries are contained, and no
victim IP addresses are published.

Synthetic samples (built from the documented format during the analysis) are
labelled as such on the page: `ehost`, the Edge frame, and `gp_test.bin`
(a lab reconstruction).

## Scope

- Defensive analysis / teaching material; the decoders only parse bytes and
  never contact the network.
- Everything is self-contained: no external script, font, stylesheet or image.
- Some evidence lines (persistence, victim statistics) come from the SilverFox
  handoff documents and are not re-verified by this repo.

See also the sibling repositories: `silverfox` (rules + extractor),
`carrier-carve` (generic carrier decoder), `unpackflow` (chain orchestration),
`silverfox-campaign` (dataset + dashboard), `byovd-guard` (BYOVD triage).

## License

Apache-2.0 — see [LICENSE](LICENSE).
