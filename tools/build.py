#!/usr/bin/env python3
"""Build the silverfox-explainer data file and single-file page.

    python tools/build.py            # regenerate data/chain.json + docs/index.html
    python tools/build.py --check    # exit 1 when the checked-in output is stale
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
DOCS_DIR = ROOT / "docs"
GENERATED = "2026-12-23"
FAMILY = "SilverFox / ValleyRAT"
SCHEMA = "silverfox-explainer/1"

STAGES = [
    {
        "id": "delivery",
        "kind": "evidence",
        "title": "投递链 Delivery",
        "teaser": "SEO 仿冒页 → 下载包 → dpr8q2.exe",
        "summary": (
            "受害者从仿冒的 SEO 页面（ttianyancha.net / obsidianso.com）被跳到 signu.eu.cc，"
            "下载 dpinst_x64.in_06.zip；解压后得到伪装成 Mozilla Firefox 更新器的 dpr8q2.exe"
            "（149,320 B）。之后从阿里云 OSS 拉取后续文件（t2t.jpg / t3t.jpg / ff4.jpg / gp.dat / f.dat / tad）。"
        ),
        "artifact": {
            "name": "dpr8q2.exe",
            "sha256": "6D6BA2BC9AD414837826F7278BC3E0116F1AEDA02D0C2284ED65819F5D9180A8",
            "size": 149320,
        },
        "tech": ["T1204.002", "T1583.001", "T1105"],
        "facts": [
            "入口域名：ttianyancha.net / obsidianso.com → signu.eu.cc（AS25820，104.224.129.217）",
            "下载：dpinst_x64.in_06.zip → dpr8q2.exe（Firefox 更新器外壳，CEF 壳）",
            "UA：OneDrive；URL 后缀 /gp.dat /f.dat /tad /ooo.jpg /t2t.jpg /t3t.jpg /ff4.jpg",
            "OSS：2027mz.oss-cn-hangzhou.aliyuncs.com · xi12gd.oss-cn-beijing.aliyuncs.com",
        ],
        "evidence": [
            "仿冒页面 ttianyancha.net / obsidianso.com → 跳转 signu.eu.cc（证书 2026-12-10）",
            "dpinst_x64.in_06.zip（exe 8c8039ba…）→ 落地 dpr8q2.exe（6D6BA2BC…，149,320 B）",
            "OSS 下载：/ooo.jpg /t2t.jpg /t3t.jpg /ff4.jpg /gp.dat /f.dat /drops.jpg",
            "后续阶段：image.png → image.dll → rundll32.dat!Edge；驱动 TrueSight.sys（TCLService）",
        ],
    },
    {
        "id": "host",
        "title": "宿主尾部 Host tail (dpr8q2.exe)",
        "teaser": "marker + 5,640 B RC4 密文（ASCII key）",
        "summary": (
            "dpr8q2.exe 在 0x23138（143,672）处有 8 字节 marker 2D C4 BA CE 4F 6A FC EB，"
            "其后 5,640 B 用 ASCII 密钥做 RC4；解出的 5,640 B sha256 为 8D0379B4…7370，"
            "首部是 PE/数据段结构。"
        ),
        "artifact": {
            "name": "dpr8q2.exe",
            "sha256": "6D6BA2BC9AD414837826F7278BC3E0116F1AEDA02D0C2284ED65819F5D9180A8",
            "size": 149320,
        },
        "tech": ["T1027.002", "T1140"],
        "facts": [
            "marker offset 0x23138 (143,672) · 8 B：2D C4 BA CE 4F 6A FC EB",
            "cipher 5,640 B · RC4 key NYGpuKKiU7?[0kt",
            "plain sha256 8D0379B49E1BEF29FCE65CF3313739EA818DBD90FA3F87775DD20C3CED6A7370",
            "页内只放密文头 96 B；解出的前 48 B 与记录一致",
        ],
        "decoder": "hostTail",
        "sample": "host_tail",
        "input": "cipher_head_hex",
        "input_note": "密文头 96 B（十六进制）——可自行修改后重跑",
        "params": [{"name": "key", "label": "RC4 key (ascii)", "value": "NYGpuKKiU7?[0kt"}],
        "sample_note": "样本：_lab\\files\\dpr8q2.exe 尾部 0x23138+8 起的 96 B（完整尾部 5,640 B）",
    },
    {
        "id": "carrier",
        "title": "图片载体 Image carrier (t3t.jpg → image.png → image.dll)",
        "teaser": "末 5 字节 [u32 offset][u8 key]，逐字节滚动 XOR",
        "summary": (
            "t3t.jpg 末 5 字节给出 offset 928 / key 69，解出 image.png（5,124,053 B）；"
            "image.png 末 5 字节给出 offset 1488 / key 166，再解出 image.dll（5,122,560 B，MZ 头）。"
            "解码：b[i] ^ ((key + i) & 0xFF)，每字节 key 自增 1。"
        ),
        "artifact": {
            "name": "image.dll",
            "sha256": "310A1B9D63AEF275C93B3387A2652EE2261DC1A8E4A8B4537DBE03DBAE79B955",
            "size": 5122560,
        },
        "tech": ["T1027.009", "T1055.002"],
        "facts": [
            "t3t.jpg 末 5 B：A0 03 00 00 45 → offset 928, key 0x45 (69) → image.png（sha256 9846F0CB…）",
            "image.png 末 5 B：D0 05 00 00 A6 → offset 1488, key 0xA6 (166) → image.dll",
            "image.dll 导出 PhilipsCoInitialize@0x1060（VM 混淆），数据区含 OSS 端点",
            "解码函数：b[i] = c[i] ^ ((key + i) & 0xFF)",
        ],
        "decoder": "imageTail",
        "sample": "image_png",
        "input": "cipher_head_hex",
        "input_note": "image.png 中 image.dll 的前 64 B 密文（offset 1488 处）",
        "params": [{"name": "key", "label": "key", "value": "166"}],
        "sample_note": "样本：_lab\\objects\\t3t.jpg 第 2 层 image.png 的 64 B 密文头；key = 166",
    },
    {
        "id": "fdat",
        "title": "字符串表 f.dat (DWORD 链 XOR)",
        "teaser": "879 B → 4 个 OSS URL、dll/exe 文件名、路径",
        "summary": (
            "f.dat 每 4 字节一组：key 是上一组密文的第 4 个字节（文件序），首组 key = 0；"
            "末尾不足 4 字节的部分原样拷贝。解出的是 879 B 字符串表：4 个 aliyuncs.com 下载 URL、"
            "XPSPLOG.dll / image.png / thumbs.db 文件名、/????.txt 与 /????.log 路径。"
        ),
        "artifact": {
            "name": "f.dat",
            "sha256": "45F102081E6671AC26678BB112AC0FBB29801E8FB0AC624915D355B0211E9654",
            "size": 879,
        },
        "tech": ["T1027", "T1140"],
        "facts": [
            "DWORD 链：key = 上一组密文第 4 字节，首组 key = 0；末 3 B 原样",
            "解出 4 个 URL：…/ooo.jpg、…/t2t.jpg、…/t3t.jpg、…/ff4.jpg",
            "字符串：XPSPLOG.dll、image.png、thumbs.db、/????.txt、/????.log",
            "plain sha256 9C90B94E087ADC1EA481591144E122518A3815AC4EB4D74F45BE5F7F06DE7898",
        ],
        "decoder": "fdat",
        "sample": "fdat",
        "input": "cipher_hex",
        "input_note": "完整 f.dat（879 B 密文，十六进制）",
        "sample_note": "样本：_lab\\objects\\f.dat（879 B，完整）",
    },
    {
        "id": "gp",
        "title": "端点清单 gp.dat (RC4 六槽位)",
        "teaser": "1,593 B = [u8 markerLen][marker][1,530 B RC4]",
        "summary": (
            "首字节是 marker 长度（0x0A–0x96，本样本 62），marker 每个字节在 0x21–0x7E；"
            "余下 1,530 B 用 key dqNXOIWXKRNcFjR 做 RC4。明文按步长 0xFF 分 6 个 0x100 槽位，"
            "每槽一个 http(s):// URL（≥12 字符，遇 NUL 截断）。"
        ),
        "artifact": {
            "name": "gp_test.bin",
            "sha256": "",
            "size": 1593,
        },
        "tech": ["T1105", "T1071.001"],
        "facts": [
            "长度：1 + 62 + 1,530 = 1,593 B；marker 0x21–0x7E",
            "RC4 key：dqNXOIWXKRNcFjR（@0x84de8）；解码后回加密自检",
            "槽位：6 × 0x100，步长 0xFF；URL 必须 http(s):// 开头",
            "lab 样本解出 2 个 URL：https://10.10.10.1:8090/tad、…/tad2",
        ],
        "decoder": "gp",
        "sample": "gp",
        "input": "blob_hex",
        "input_note": "完整 gp.dat 样本（1,593 B，十六进制）",
        "sample_note": "样本：_lab\\gp_test.bin（分析期按同一格式构造的 1,593 B 样本）",
    },
    {
        "id": "ehost",
        "title": "C2 端点注册表值 ehost…ehost5",
        "teaser": "HKCU\\Software\\Micrkusite：[DWORD len][XOR(url, KEY32)]",
        "summary": (
            "REG_BINARY 值 = 4 字节小端长度 + 与 KEY32 循环异或的 URL（长度 1–255）。"
            "同一注册表键下还有 dint（分钟，≤720）、assion、ftime。KEY32 与 /tad 响应 XOR、"
            "Ed25519 公钥是同一张 32 B 表。"
        ),
        "artifact": {"name": "ehost (formatted sample)", "sha256": "", "size": 0},
        "tech": ["T1112", "T1071.001"],
        "facts": [
            "HKCU\\Software\\Micrkusite\\ehost…ehost5（REG_BINARY）",
            "格式：[u32 len][len 字节 XOR(url, KEY32)]，len 1..255",
            "KEY32 = 0cab45c1…26d9b（@0x84d90，三处复用）",
            "同键 dint = REG_DWORD，分钟 ≤ 720 → 秒 = 值 × 0x3C",
        ],
        "decoder": "ehost",
        "sample": "ehost",
        "input": "blob_hex",
        "input_note": "ehost 值（十六进制，可编辑）",
        "sample_note": "样本：按文档格式构造的值（url = https://2027mz.oss-cn-hangzhou.aliyuncs.com/gp.dat）",
    },
    {
        "id": "tad",
        "title": "/tad 响应 (XOR32 + Ed25519)",
        "teaser": "768 B = 704 B 密文主体 + 64 B 签名 (R‖S)",
        "summary": (
            "任务响应总长 65..0x6400000：前 len−64 字节是密文主体，末 64 字节是 Ed25519 签名 (R‖S)。"
            "主体逐字节与 KEY32 循环异或得明文；签名对象是 SHA-256(密文主体)，公钥 = 同一张 32 B 表。"
            "验签失败主循环终止——patch 0x31254（85 c0 → 31 c0）可跳过验签。"
        ),
        "artifact": {"name": "_old_tad.bin", "sha256": "", "size": 768},
        "tech": ["T1071.001", "T1573"],
        "facts": [
            "body 704 B + signature 64 B = 768 B",
            "body sha256 251E67D37E7F3156213AFFBEFACDDDDC8F8CE7D7EACB31A38E169227039B58DC",
            "plain sha256 AC72B2EC3DE2F27181B882F3B5F5258B7F0324E782FA855BC7B36A0AE0083B7E",
            "验签失败 → return 0；patch 后响应 = XOR(shellcode, KEY32) + 任意 64 B 签名",
        ],
        "decoder": "tad",
        "sample": "tad",
        "input": "blob_hex",
        "input_note": "完整 /tad 响应（768 B，十六进制）",
        "sample_note": "样本：_old_tad.bin（768 B，分析期捕获的 /tad 响应）",
    },
    {
        "id": "edge",
        "title": "Edge 帧 (hx 帧头 + 全帧字节变换)",
        "teaser": "((b ^ 0xFC) + 0x31) & 0xFF；magic 'hx '",
        "summary": (
            "rundll32.dat!Edge（364,544 B，导出 Edge）的帧头 15 B：3 B 魔数 `hx ` + u32 total + "
            "u32 declared + u32 flag（=1 才分发）+ payload。整帧（含头部）变换编码，解码为 "
            "((b + 0xCF) & 0xFF) ^ 0xFC。握手 payload 以 0xD5 开头 + 0x404 字节配置。"
        ),
        "artifact": {
            "name": "rundll32.dat!Edge",
            "sha256": "4F67662AE285337B17E537147E4783A6F307B25D61B362E7908B2595C4188F2A",
            "size": 364544,
        },
        "tech": ["T1071.001", "T1573"],
        "facts": [
            "encode: b -> ((b ^ 0xFC) + 0x31) & 0xFF；decode: b -> ((b + 0xCF) & 0xFF) ^ 0xFC",
            "帧头：magic 'hx ' + u32 total（含 15 B 头）+ u32 declared + u32 flag",
            "标志是 flag=1 的帧才会被分发；cmd 0x65–0x6F 加载 PE 调 PluginMe",
            "握手：payload[0] = 0xD5 + 0x404 字节配置（总 1,044 B）",
        ],
        "decoder": "edge",
        "sample": "edge",
        "input": "frame_hex",
        "input_note": "构造帧（十六进制，可编辑）",
        "sample_note": "样本：按文档构造的 1 帧（payload 17 B = 0xD5 + 00..0F，flag=1）",
    },
]

EVIDENCE = [
    {
        "name": "TCLService → C:\\Windows\\Temp\\ranchserv.jpg",
        "detail": "KERNEL_DRIVER，auto start；镜像即为落盘 TrueSight.sys（1DB3FF6E…，28,272 B）",
    },
    {
        "name": "\\\\.\\TrueSight · 9 个 IOCTL",
        "detail": "0x22DC00、0x22E000–0x22E018、0x22E044（按 PID 杀进程）",
    },
    {
        "name": "计划任务 MicrosoftEdgeUpdateTask<8位>",
        "detail": "ITaskService COM 创建，PT1M 重复；Task1 写 Defender\\Exclusions\\Paths 后自删",
    },
    {
        "name": "Run 键 Alibaba SecurityHealtha / Tencent SecurityHealth",
        "detail": "指向 C:\\Program Files\\Common Files\\scvhost.exe 等路径",
    },
    {
        "name": "HKCU\\Software\\Micrkusite",
        "detail": "ehost…ehost5（端点）、dint（间隔分钟）、assion、ftime",
    },
    {
        "name": "互斥体 / 崩溃日志",
        "detail": "Global\\MicrkusiteUpdaterInstance；C:\\Users\\Public\\executor_worker_crash.txt",
    },
    {
        "name": "杀软名单 215 条（212 唯一名）",
        "detail": "驱动/加载器按名单杀进程；按哈希封 TrueSight.sys 会影响合法 Adlice 工具",
    },
    {
        "name": "受害面（不发布明细）",
        "detail": "1,013 个 CN IP，20 省；本仓库只发布聚合计数，不含具体 IP",
    },
]

TEMPLATE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SilverFox / ValleyRAT — 银狐解剖图</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--fg:#e6edf3;--dim:#8b949e;--acc:#58a6ff;--ok:#3fb950;--bad:#f85149;--mono:ui-monospace,SFMono-Regular,Consolas,"Cascadia Mono","Liberation Mono",monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
header{padding:28px 24px 12px;border-bottom:1px solid var(--line)}
h1{margin:0 0 4px;font-size:24px}
.sub{color:var(--dim);margin:0}
.stats{display:flex;gap:24px;margin-top:14px;flex-wrap:wrap}
.stat{display:flex;gap:6px;align-items:baseline}
.stat b{font-size:20px}
.stat span{color:var(--dim);font-size:13px}
main{display:grid;grid-template-columns:280px 1fr;min-height:70vh}
nav#stages{border-right:1px solid var(--line);padding:12px;display:flex;flex-direction:column;gap:6px}
.stage-btn{display:flex;gap:10px;align-items:center;width:100%;text-align:left;background:transparent;border:1px solid transparent;color:var(--fg);padding:8px 10px;border-radius:6px;cursor:pointer;font:inherit}
.stage-btn:hover{background:#1f2630}
.stage-btn.active{background:#1f6feb22;border-color:#1f6feb66}
.stage-num{font-family:var(--mono);color:var(--dim);font-size:12px}
.stage-name{font-size:13.5px}
#panel{padding:20px 26px 30px;min-width:0}
h2{margin:0 0 4px;font-size:20px}
.teaser{color:var(--acc);margin:0 0 10px}
.meta{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:12px 0}
.artifact{font-family:var(--mono);font-size:13px}
.sha{font-size:12px;color:var(--dim);word-break:break-all}
.badge{font-family:var(--mono);font-size:12px;border:1px solid var(--line);border-radius:10px;padding:1px 8px;color:var(--dim)}
.facts,.evidence{color:var(--dim);font-size:13.5px;margin:8px 0 14px;padding-left:20px}
.demo{margin-top:14px;border:1px solid var(--line);border-radius:8px;padding:14px;background:var(--panel)}
.demo h3{margin:0 0 6px;font-size:13px;color:var(--dim);text-transform:uppercase;letter-spacing:.04em}
textarea.hex{width:100%;font-family:var(--mono);font-size:12px;background:#0b0f14;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:8px;resize:vertical;word-break:break-all}
.params{display:flex;gap:14px;flex-wrap:wrap;margin:10px 0 4px;font-size:13px;color:var(--dim)}
.param-input{font-family:var(--mono);background:#0b0f14;color:var(--fg);border:1px solid var(--line);border-radius:4px;padding:4px 6px;margin-left:4px}
button.run{background:#238636;color:#fff;border:0;border-radius:6px;padding:7px 14px;cursor:pointer;font:inherit}
button.run:hover{filter:brightness(1.1)}
pre.out{margin:0;font-family:var(--mono);font-size:12.5px;white-space:pre-wrap;word-break:break-all;background:#0b0f14;border:1px solid var(--line);border-radius:6px;padding:10px;min-height:60px}
.line{color:var(--fg)}
.line.bad{color:var(--bad)}
.note{color:var(--dim);font-size:12.5px;margin:8px 0 0}
#evidence{max-width:1100px;margin:0 auto;padding:24px 26px;border-top:1px solid var(--line)}
#evidence h2{font-size:17px}
#evidence-list{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.ev-item{border:1px solid var(--line);border-radius:6px;padding:10px 12px;font-size:13px}
.ev-item p{margin:4px 0 0;color:var(--dim)}
footer{color:var(--dim);font-size:12.5px;padding:0 26px 30px;max-width:1100px;margin:0 auto}
@media (max-width:860px){main{grid-template-columns:1fr}nav#stages{border-right:0;border-bottom:1px solid var(--line);flex-direction:row;flex-wrap:wrap}.stage-btn{width:auto}#evidence-list{grid-template-columns:1fr}}
</style>
</head>
<body>
<header>
  <h1 id="title">SilverFox / ValleyRAT — 银狐解剖图</h1>
  <p class="sub">一页式加载链解读：8 段，7 个可交互解码器；所有样本字节内嵌，离线可用。</p>
  <div class="stats">
    <div class="stat"><b id="stat-stages">8</b><span>stages</span></div>
    <div class="stat"><b id="stat-decoders">7</b><span>decoders</span></div>
    <div class="stat"><b id="stat-family">SilverFox / ValleyRAT</b><span>family</span></div>
  </div>
</header>
<main>
  <nav id="stages" aria-label="stages"></nav>
  <section id="panel"></section>
</main>
<section id="evidence">
  <h2>持久化 / 工具证据 Persistence &amp; tooling evidence</h2>
  <div id="evidence-list"></div>
</section>
<footer>
  数据来自 SilverFox 分析交接（2026-12-14 / 2026-12-17）。不含样本二进制与受害 IP；解码器为防御性解析，不访问网络。
  相关仓库：<code>silverfox</code>（规则）、<code>carrier-carve</code>（载体解码）、<code>unpackflow</code>（链编排）、<code>silverfox-campaign</code>（数据集）、<code>byovd-guard</code>（BYOVD 排查）。
</footer>
<script>window.SILVERFOX_DATA = %%DATA%%;</script>
<script>%%DECODERS%%</script>
<script>%%APP%%</script>
</body>
</html>
"""


def build_data():
    samples = json.loads((DATA_DIR / "samples.json").read_text(encoding="utf-8"))
    return {
        "schema": SCHEMA,
        "family": FAMILY,
        "generated": GENERATED,
        "stages": STAGES,
        "samples": samples,
        "evidence": EVIDENCE,
    }


def render_html(data):
    decoders = (ROOT / "app" / "decoders.js").read_text(encoding="utf-8")
    app = (ROOT / "app" / "explain.js").read_text(encoding="utf-8")
    data_js = json.dumps(data, ensure_ascii=False, indent=1).replace("</", "<\\/")
    return (
        TEMPLATE.replace("%%DATA%%", data_js)
        .replace("%%DECODERS%%", decoders)
        .replace("%%APP%%", app)
    )


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail when generated files are stale")
    args = ap.parse_args(argv)

    data = build_data()
    chain = {k: v for k, v in data.items() if k != "samples"}
    html = render_html(data)
    chain_text = json.dumps(chain, ensure_ascii=False, indent=1) + "\n"
    outputs = {
        DATA_DIR / "chain.json": chain_text,
        DOCS_DIR / "index.html": html,
    }

    if args.check:
        stale = []
        for path, want in outputs.items():
            have = path.read_text(encoding="utf-8") if path.exists() else None
            if have != want:
                stale.append(str(path.relative_to(ROOT)))
        if stale:
            print("stale: " + ", ".join(stale), file=sys.stderr)
            return 1
        print("up to date")
        return 0

    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    for path, text in outputs.items():
        path.write_text(text, encoding="utf-8", newline="\n")
        print("wrote %s (%d chars)" % (path.relative_to(ROOT), len(text)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
