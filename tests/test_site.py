"""The website in pages/: links and anchors resolve, and the docs match the scripts and the example config."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGES = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "pages").glob("*.html")}


class SiteTest(unittest.TestCase):
    def test_links_and_anchors_resolve(self):
        for name, html in PAGES.items():
            for url in re.findall(r'(?:href|src)="(?!https?:|data:)([^"]+)"', html):
                path, _, anchor = url.partition("#")
                target = name if not path else "index.html" if path == "./" else path
                self.assertTrue((ROOT / "pages" / target).is_file(), f"{name}: {url}")
                if anchor:
                    self.assertIn(f'id="{anchor}"', PAGES[target], f"{name}: {url}")
            for path in re.findall(r"agent-audit/(?:blob|tree)/main/([^\"#]+)", html):
                self.assertTrue((ROOT / path).exists(), f"{name}: {path}")

    def test_docs_list_every_option_and_setting(self):
        docs = PAGES["docs.html"]
        rows = dict(re.findall(r"<tr><td><code>(\w+\.py)</code></td><td>.*?</td><td>(.*?)</td></tr>", docs))
        self.assertIn("recon.py", rows)
        for script, options in rows.items():
            source = (ROOT / "scripts" / script).read_text(encoding="utf-8")
            self.assertEqual(set(re.findall(r"--[\w-]+", options)),
                             set(re.findall(r'add_argument\(\s*"(--[\w-]+)"', source)), script)
        config = (ROOT / "audit.config.example.yml").read_text(encoding="utf-8")
        table = docs.split('<section id="config">')[1].split("</table>")[0]
        self.assertEqual(set(re.findall(r"<tr><td><code>(\w+)</code>", table)),
                         set(re.findall(r"^(\w+):", config, re.M)))


if __name__ == "__main__":
    unittest.main()
