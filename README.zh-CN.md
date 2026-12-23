# silverfox-explainer（中文说明）

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

一页交互式 **银狐 / ValleyRAT 加载链解剖图**：8 段链，7 个在浏览器里直接跑的字节级解码器；真实样本字节内嵌在页面里，完全离线。

用任意浏览器打开 **[docs/index.html](docs/index.html)** 即可——不需要服务器、不联网、无依赖。

## 页面里有什么

在左侧选一个阶段；右侧面板给出解释，并在适用时让你修改十六进制样本、重新运行解码器。

| # | 阶段 | 解码器 / 证据 |
|---|---|---|
| 1 | 投递链（SEO 仿冒页 → zip → `dpr8q2.exe`） | 证据列表：域名、OSS 路径、哈希 |
| 2 | `dpr8q2.exe` 宿主尾部（marker + 5,640 B） | RC4，ASCII 密钥 `NYGpuKKiU7?[0kt` |
| 3 | 图片载体 `t3t.jpg` → `image.png` → `image.dll` | 末 5 字节 `[u32 offset][u8 key]`，滚动 XOR |
| 4 | 字符串表 `f.dat`（879 B） | DWORD 链 XOR → OSS URL、文件名、路径 |
| 5 | 端点清单 `gp.dat`（1,593 B） | RC4，步长 `0xFF` 的 6 个 URL 槽位 |
| 6 | `HKCU\Software\Micrkusite\ehost…ehost5` | `[u32 len][XOR(url, KEY32)]` |
| 7 | `/tad` 响应（768 B） | 主体 XOR32，末 64 B Ed25519 签名 |
| 8 | Edge 帧（`hx ` 帧头，15 B） | `((b ^ 0xFC) + 0x31) & 0xFF`，可回编码验证 |

阶段下方还有一块紧凑的证据区：驱动/服务（`TCLService` → `ranchserv.jpg`）、9 个 IOCTL、计划任务、Run 键、`Micrkusite` 值、杀软名单数量，以及受害面计数（只有聚合值）。

## 快速开始

```bash
# 直接打开
start docs\index.html            # 或在文件管理器里双击

# 改了 tools/build.py 或 app/* 之后重建 data/chain.json + docs/index.html
python tools/build.py
python tools/build.py --check    # CI 同样的新鲜度检查

# 测试
node --test tests/decoders.test.mjs                # 12 个解码器测试（用真实字节样本）
python -m unittest discover -s tests   # 构建 / schema / 单文件检查
```

## 仓库结构

| 路径 | 说明 |
|---|---|
| `docs/index.html` | 生成的单文件页面（数据与解码器全部内联） |
| `app/decoders.js` | 纯解码库（浏览器全局 + CommonJS 双用） |
| `app/explain.js` | 页面逻辑：导航、十六进制输入、结果渲染 |
| `tools/build.py` | 阶段定义 + HTML 模板 → 写 `data/chain.json`、`docs/index.html` |
| `data/samples.json` | 从实验样本里抽出的真实字节（十六进制） |
| `data/chain.json` | 生成的阶段元数据（已提交） |
| `tests/decoders.test.mjs` | Node 测试：RC4 向量、SHA-256 对 `node:crypto`、全部解码器 |
| `tests/test_build.py` | Python 测试：`--check`、schema、单文件页面、解码器名 |

## 样本

`data/samples.json` 只放解码器需要的字节片段：宿主尾部 96 B 密文头、每层图片各 64 B 头、完整 879 B `f.dat`、完整 1,593 B `gp_test.bin`、完整 768 B `/tad` 响应，以及 `ehost` / Edge 的构造样本。不含 PE 二进制，也不发布受害 IP。

构造类样本（分析期按文档格式生成）在页面上都标注了：`ehost`、Edge 帧，以及 `gp_test.bin`（分析期重构样本）。

## 范围

- 防御性分析与教学材料；解码器只解析字节，不访问网络。
- 页面自包含：没有外部脚本、字体、样式表或图片。
- 部分证据条目（持久化、受害面统计）来自 SilverFox 交接文档，本仓库未重新验证。

相关仓库：`silverfox`（规则 + 提取器）、`carrier-carve`（通用载体解码）、`unpackflow`（链编排）、`silverfox-campaign`（数据集 + 看板）、`byovd-guard`（BYOVD 排查）。

## 许可证

Apache-2.0 —— 见 [LICENSE](LICENSE)。
