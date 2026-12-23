# silverfox-explainer（日本語）

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

**SilverFox / ValleyRAT ローダーチェーンの解剖図**を 1 ページでインタラクティブに：8 ステージ、ブラウザ上で動くバイトレベルのデコーダ 7 本、実サンプルのバイトをページに内蔵、完全オフライン。

任意のブラウザで **[docs/index.html](docs/index.html)** を開くだけ —— サーバー不要、ネットワーク不要、依存関係なし。

## ページの内容

左でステージを選ぶと、パネルに解説と（該当する場合）16 進サンプルの編集・デコーダの再実行ができます。

| # | ステージ | デコーダ / 証拠 |
|---|---|---|
| 1 | 配布チェーン（SEO 偽装 → zip → `dpr8q2.exe`） | 証拠リスト：ドメイン、OSS パス、ハッシュ |
| 2 | `dpr8q2.exe` ホスト尾部（marker + 5,640 B） | RC4、ASCII キー `NYGpuKKiU7?[0kt` |
| 3 | 画像キャリア `t3t.jpg` → `image.png` → `image.dll` | 末尾 5 B `[u32 offset][u8 key]`、ローリング XOR |
| 4 | 文字列テーブル `f.dat`（879 B） | DWORD チェーン XOR → OSS URL、ファイル名、パス |
| 5 | エンドポイント一覧 `gp.dat`（1,593 B） | RC4、ストライド `0xFF` の 6 つの URL スロット |
| 6 | `HKCU\Software\Micrkusite\ehost…ehost5` | `[u32 len][XOR(url, KEY32)]` |
| 7 | `/tad` 応答（768 B） | 本文 XOR32、末尾 64 B Ed25519 署名 |
| 8 | Edge フレーム（`hx ` ヘッダ、15 B） | `((b ^ 0xFC) + 0x31) & 0xFF`、再エンコードで往復確認 |

ステージの下には証拠セクション：ドライバ／サービス（`TCLService` → `ranchserv.jpg`）、9 つの IOCTL、スケジュールタスク、Run キー、`Micrkusite` の値、AV ターゲットリストの数、被害者数（集計のみ）。

## クイックスタート

```bash
# そのまま開く
start docs\index.html            # またはファイルマネージャーでクリック

# tools/build.py や app/* を編集したら再生成
python tools/build.py
python tools/build.py --check    # CI と同じ鮮度チェック

# テスト
node --test tests/decoders.test.mjs                # 実サンプルを使ったデコーダテスト 12 件
python -m unittest discover -s tests   # ビルド / スキーマ / 単一ファイルのチェック
```

## リポジトリ構成

| パス | 説明 |
|---|---|
| `docs/index.html` | 生成された単一ファイルページ（データとデコーダをすべてインライン化） |
| `app/decoders.js` | 純粋なデコーダライブラリ（ブラウザグローバル + CommonJS） |
| `app/explain.js` | ページロジック：ナビゲーション、16 進入力、結果表示 |
| `tools/build.py` | ステージ定義 + HTML テンプレート → `data/chain.json`、`docs/index.html` を出力 |
| `data/samples.json` | 実験サンプルから抽出した実バイト（16 進） |
| `data/chain.json` | 生成されたステージメタデータ（コミット済み） |
| `tests/decoders.test.mjs` | Node テスト：RC4 ベクタ、SHA-256 対 `node:crypto`、全デコーダ |
| `tests/test_build.py` | Python テスト：`--check`、スキーマ、単一ファイル、デコーダ名 |

## サンプル

`data/samples.json` にはデコーダが必要とするバイト片のみ：ホスト尾部の 96 B 暗号文ヘッド、各画像レイヤの 64 B ヘッド、完全な 879 B `f.dat`、完全な 1,593 B `gp_test.bin`、完全な 768 B `/tad` 応答、`ehost` / Edge の構築サンプル。PE バイナリは含まず、被害者 IP も公開しません。

構築サンプル（分析中に文書化された形式で生成）はページ上でその旨を明記：`ehost`、Edge フレーム、`gp_test.bin`（ラボ再構築サンプル）。

## スコープ

- 防御的分析・教材。デコーダはバイトを解析するだけで、ネットワークにアクセスしません。
- ページは自己完結：外部スクリプト、フォント、スタイルシート、画像なし。
- 一部の証拠項目（永続化、被害者統計）は SilverFox 引き継ぎ文書に基づくもので、本リポジトリでは再検証していません。

関連リポジトリ：`silverfox`（ルール + 抽出器）、`carrier-carve`（汎用キャリアデコーダ）、`unpackflow`（チェーン編成）、`silverfox-campaign`（データセット + ダッシュボード）、`byovd-guard`（BYOVD 調査）。

## ライセンス

Apache-2.0 — [LICENSE](LICENSE)。
