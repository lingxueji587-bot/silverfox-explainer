/* silverfox-explainer — page logic (no external dependencies) */
(function () {
  "use strict";
  var D = window.SilverFoxDecoders;
  var DATA = window.SILVERFOX_DATA;
  var state = { stage: DATA.stages[0].id };

  function el(tag, attrs, children) {
    var n = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "class") n.className = attrs[k];
        else if (k === "text") n.textContent = attrs[k];
        else n.setAttribute(k, attrs[k]);
      });
    }
    (children || []).forEach(function (c) {
      n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return n;
  }

  function hexToAscii(bytes, limit) {
    var out = "";
    var n = Math.min(bytes.length, limit || bytes.length);
    for (var i = 0; i < n; i++) {
      var b = bytes[i];
      out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
    }
    return out;
  }

  function sha256Hex(bytes) { return D.sha256(bytes); }

  // ---------------------------------------------------------------- nav -----
  function renderNav() {
    var nav = document.getElementById("stages");
    nav.innerHTML = "";
    DATA.stages.forEach(function (st, i) {
      var b = el("button", {
        class: "stage-btn" + (st.id === state.stage ? " active" : ""),
        type: "button",
      }, [
        el("span", { class: "stage-num", text: String(i + 1).padStart(2, "0") }),
        el("span", { class: "stage-name", text: st.title }),
      ]);
      b.addEventListener("click", function () {
        state.stage = st.id;
        renderNav();
        renderPanel();
      });
      nav.appendChild(b);
    });
  }

  // ---------------------------------------------------------------- panel ---
  function badge(text, cls) { return el("span", { class: "badge " + (cls || ""), text: text }); }

  function sampleNote(stage) {
    return stage.sample_note ? el("p", { class: "note", text: stage.sample_note }) : null;
  }

  function decodeBlock(stage) {
    var sample = DATA.samples[stage.sample];
    var input = sample[stage.input];
    var box = el("div", { class: "demo" });

    box.appendChild(el("h3", { text: "字节样本 Byte sample" }));
    var ta = el("textarea", { class: "hex", spellcheck: "false", rows: "5" });
    ta.value = input;
    box.appendChild(ta);
    box.appendChild(el("p", { class: "note", text: stage.input_note || "十六进制字节（可自行修改后重跑）" }));

    var params = {};
    var paramRow = el("div", { class: "params" });
    (stage.params || []).forEach(function (p) {
      var inp = el("input", { type: "text", class: "param-input", spellcheck: "false" });
      inp.value = p.value;
      params[p.name] = inp;
      paramRow.appendChild(el("label", { text: p.label + " " }, [inp]));
    });
    if ((stage.params || []).length) box.appendChild(paramRow);

    var btn = el("button", { class: "run", type: "button", text: "▶ 运行解码器 Run decoder" });
    var out = el("pre", { class: "out" });
    box.appendChild(el("div", { class: "row" }, [btn]));
    box.appendChild(el("h3", { text: "解码结果 Result" }));
    box.appendChild(out);

    btn.addEventListener("click", function () {
      out.innerHTML = "";
      try {
        var values = {};
        Object.keys(params).forEach(function (k) { values[k] = params[k].value; });
        var res = runDecoder(stage.decoder, D.hexToBytes(ta.value), values);
        formatResult(stage, res).forEach(function (line) {
          out.appendChild(el("div", { class: line.bad ? "line bad" : "line", text: line.text }));
        });
      } catch (err) {
        out.appendChild(el("div", { class: "line bad", text: "error: " + err.message }));
      }
    });
    setTimeout(function () { btn.click(); }, 0);
    return box;
  }

  function runDecoder(kind, bytes, params) {
    switch (kind) {
      case "hostTail":
        return { bytes: D.decodeHostTail(bytes, params.key) };
      case "imageTail":
        var k = parseInt(params.key, 0);
        if (isNaN(k)) throw new Error("key must be a number (decimal or 0x..)");
        return { bytes: D.decodeImageTail(bytes, k & 0xff) };
      case "fdat":
        return D.decodeFdat(bytes);
      case "gp":
        return D.decodeGp(bytes);
      case "ehost":
        return D.decodeEhost(bytes);
      case "tad":
        return D.decodeTad(bytes);
      case "edge":
        return D.decodeEdge(bytes);
    }
    throw new Error("unknown decoder " + kind);
  }

  function formatResult(stage, res) {
    var lines = [];
    var S = DATA.samples[stage.sample];
    var add = function (t, bad) { lines.push({ text: t, bad: !!bad }); };
    var check = function (label, got, expected) {
      add((got === expected ? "✓ " : "✗ ") + label + ": " + got + (got === expected ? "" : "  (期望 " + expected + ")"), got !== expected);
    };

    if (res.bytes) {
      var b = res.bytes;
      add("输出字节数 decoded bytes: " + b.length);
      add("hex head   : " + D.bytesToHex(b.subarray(0, 48)));
      add("ascii head : " + hexToAscii(b, 64));
      var magic = D.bytesToHex(b.subarray(0, 4));
      add("magic: " + magic + (magic === "4d5a9000" ? "  (MZ / PE)" : magic === "89504e47" ? "  (PNG)" : ""));
      if (S.plain_head_hex && stage.input_ends_with_head !== false) {
        check("plain head matches recorded sample", D.bytesToHex(b.subarray(0, 48)), S.plain_head_hex);
      }
      return lines;
    }

    if (res.plain && res.strings) {
      add("解出字符串 strings (" + res.strings.length + "):");
      res.strings.slice(0, 40).forEach(function (s) { add("  " + s); });
      if (S.plain_sha256) check("sha256(plain)", sha256Hex(res.plain), S.plain_sha256);
      return lines;
    }

    if (res.urls) {
      add("marker length: " + res.marker_len + "  marker: " + res.marker_hex);
      res.urls.forEach(function (u, i) { add("slot " + i + ": " + u); });
      add("plain length: " + res.plain.length);
      return lines;
    }

    if (res.url !== undefined) {
      add("len field: " + res.len);
      add("url: " + res.url);
      check("round-trip encode", D.bytesToHex(D.encodeEhost(res.url)), D.bytesToHex(D.encodeEhost(S.url_ascii)));
      return lines;
    }

    if (res.signature) {
      add("body length: " + res.body.length + "  signature length: " + res.signature.length);
      add("body sha256 : " + res.body_sha256);
      if (S.body_sha256) check("sha256(body)", res.body_sha256, S.body_sha256);
      if (S.plain_sha256) check("sha256(plain)", sha256Hex(res.plain), S.plain_sha256);
      add("plain head  : " + D.bytesToHex(res.plain.subarray(0, 64)));
      add("note: Ed25519 signature is verified in the Windows client; this page only shows the XOR32 layer.");
      return lines;
    }

    if (res.cmd !== undefined) {
      add("magic: hx   total: " + res.total + "   declared: " + res.declared + "   flag: " + res.flag);
      add("cmd byte: 0x" + (res.cmd === null ? "??" : res.cmd.toString(16)));
      add("payload hex: " + D.bytesToHex(res.payload.subarray(0, 32)));
      add("payload ascii: " + hexToAscii(res.payload, 64));
      add("re-encode equals input: " + (D.bytesToHex(D.encodeEdge(res.payload, res.flag)) === D.bytesToHex(D.hexToBytes(document.querySelector("textarea.hex").value))));
      return lines;
    }

    add(JSON.stringify(res, function (k, v) { return v && v.byteLength !== undefined ? Array.from(v) : v; }));
    return lines;
  }

  function evidenceBlock(stage) {
    var box = el("div", { class: "demo" });
    box.appendChild(el("h3", { text: "证据 Evidence" }));
    var ul = el("ul", { class: "evidence" });
    (stage.evidence || []).forEach(function (e) { ul.appendChild(el("li", { text: e })); });
    box.appendChild(ul);
    return box;
  }

  function renderPanel() {
    var stage = DATA.stages.filter(function (s) { return s.id === state.stage; })[0];
    var panel = document.getElementById("panel");
    panel.innerHTML = "";
    panel.appendChild(el("h2", { text: stage.title }));
    panel.appendChild(el("p", { class: "teaser", text: stage.teaser }));
    panel.appendChild(el("p", { text: stage.summary }));

    var meta = el("div", { class: "meta" });
    if (stage.artifact) {
      var a = stage.artifact;
      meta.appendChild(el("div", { class: "artifact" }, [
        el("strong", { text: a.name }),
        el("span", { text: "  " + a.size.toLocaleString() + " B  " }),
      ]));
      if (a.sha256) meta.appendChild(el("code", { class: "sha", text: "sha256 " + a.sha256 }));
    }
    (stage.tech || []).forEach(function (t) { meta.appendChild(badge(t)); });
    panel.appendChild(meta);

    (stage.facts || []).length && panel.appendChild(el("ul", { class: "facts" },
      (stage.facts || []).map(function (f) { return el("li", { text: f }); })));

    if (stage.kind === "evidence") panel.appendChild(evidenceBlock(stage));
    else panel.appendChild(decodeBlock(stage));
    if (stage.sample_note) panel.appendChild(sampleNote(stage));
  }

  function renderEvidenceSection() {
    var box = document.getElementById("evidence-list");
    box.innerHTML = "";
    DATA.evidence.forEach(function (e) {
      box.appendChild(el("div", { class: "ev-item" }, [
        el("strong", { text: e.name }),
        el("p", { text: e.detail }),
      ]));
    });
  }

  function renderHeader() {
    document.getElementById("stat-stages").textContent = String(DATA.stages.length);
    document.getElementById("stat-decoders").textContent = String(
      DATA.stages.filter(function (s) { return s.kind !== "evidence"; }).length
    );
    document.getElementById("stat-family").textContent = DATA.family;
  }

  document.addEventListener("DOMContentLoaded", function () {
    renderHeader();
    renderNav();
    renderPanel();
    renderEvidenceSection();
  });
})();
