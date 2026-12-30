import os
import sys
import tempfile
import unittest

from pack_fixture import ROOT, SEMGREP, assert_neutral, assert_recon_loads, score_scanner

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import recon  # noqa: E402

FIXTURE = "browser-app"


class BrowserPackTest(unittest.TestCase):
    def test_fixture_is_neutral(self):
        assert_neutral(self, os.path.join(ROOT, "tests", "fixtures", FIXTURE))

    def test_recon_loads_pack(self):
        assert_recon_loads(self, FIXTURE, "browser")

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_scanner_matches_answer_key(self):
        score_scanner(self, FIXTURE, ["core", "browser"])


class PlainFrontendTest(unittest.TestCase):
    def loads(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                path = os.path.join(d, *name.split("/"))
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            return "browser" in [p["name"] for p in recon.run(d, {})["packs"]]

    API = {"package.json": '{"dependencies": {"express": "5"}}', "server.js": "app.get('/x', h)"}

    def test_page_with_own_scripts_below_the_root(self):
        for path in ("public/index.html", "apps/site/public/index.html", "static/viewer.html"):
            for src in ('src="app.js"', 'type="module" src="/js/app.js?v=2"', "defer src=./app.js"):
                with self.subTest(path=path, src=src):
                    self.assertTrue(self.loads(dict(self.API, **{path: "<body><script %s></script>" % src})))

    def test_html_that_is_not_the_frontend(self):
        own = '<script src="app.js"></script>'
        for name, files in {
            "generated docs": {"docs/api/index.html": own},
            "test fixture": {"tests/fixtures/public/index.html": own},
            "generator tag": {"public/index.html": '<meta name="generator" content="TypeDoc">' + own},
            "swagger page": {"public/index.html": '<div id="swagger-ui"></div>' + own},
            "no script": {"public/index.html": "<h1>API</h1>"},
            "other origin only": {"public/index.html": '<script src="https://cdn.example/a.js"></script><script src="//cdn.example/b.js"></script>'},
        }.items():
            with self.subTest(name):
                self.assertFalse(self.loads(dict(self.API, **files)))


if __name__ == "__main__":
    unittest.main()
