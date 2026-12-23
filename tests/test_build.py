"""Python-side checks for the generated explainer data and page."""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DECODERS = {
    "hostTail": "decodeHostTail",
    "imageTail": "decodeImageTail",
    "fdat": "decodeFdat",
    "gp": "decodeGp",
    "ehost": "decodeEhost",
    "tad": "decodeTad",
    "edge": "decodeEdge",
}


class TestBuild(unittest.TestCase):
    def test_generated_outputs_are_current(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "build.py"), "--check"],
            capture_output=True, text=True, cwd=ROOT,
        )
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

    def test_chain_schema(self):
        chain = json.loads((ROOT / "data" / "chain.json").read_text(encoding="utf-8"))
        self.assertEqual(chain["schema"], "silverfox-explainer/1")
        self.assertEqual(chain["family"], "SilverFox / ValleyRAT")
        stages = chain["stages"]
        self.assertEqual(len(stages), 8)
        self.assertEqual(len({s["id"] for s in stages}), 8)
        samples = json.loads((ROOT / "data" / "samples.json").read_text(encoding="utf-8"))
        decode_stages = 0
        for s in stages:
            for key in ("id", "title", "teaser", "summary", "tech"):
                self.assertIn(key, s, s["id"])
            if s.get("kind") == "evidence":
                self.assertTrue(s.get("evidence"), s["id"])
            else:
                decode_stages += 1
                self.assertIn(s["decoder"], DECODERS, s["id"])
                self.assertIn(s["sample"], samples, s["id"])
                self.assertIn(s["input"], samples[s["sample"]], s["id"])
        self.assertEqual(decode_stages, 7)
        self.assertEqual(len(chain["evidence"]), 8)

    def test_samples_are_even_length_hex(self):
        samples = json.loads((ROOT / "data" / "samples.json").read_text(encoding="utf-8"))
        for name, section in samples.items():
            for key, value in section.items():
                if isinstance(value, str) and key.endswith("_hex"):
                    self.assertEqual(len(value) % 2, 0, f"{name}.{key}")
                    self.assertTrue(re.fullmatch(r"[0-9a-f]+", value), f"{name}.{key}")

    def test_page_is_single_file(self):
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<script src=", html)
        self.assertNotIn('rel="stylesheet"', html)
        self.assertIn("window.SILVERFOX_DATA =", html)
        self.assertIn("SilverFoxDecoders", html)
        self.assertIn("'hx '", html)
        self.assertNotIn("1013 IP", html)

    def test_decoder_names_exist_in_js(self):
        js = (ROOT / "app" / "decoders.js").read_text(encoding="utf-8")
        for stage_name, fn in DECODERS.items():
            self.assertIn("function " + fn + "(", js, stage_name)


if __name__ == "__main__":
    unittest.main()
