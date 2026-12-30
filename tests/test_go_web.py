import os
import sys
import time
import unittest

from pack_fixture import ROOT, SEMGREP, assert_neutral, assert_recon_loads, score_scanner

sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib import coverage  # noqa: E402

FIXTURE = "go-web-app"


class GoWebPackTest(unittest.TestCase):
    def test_fixture_is_neutral(self):
        assert_neutral(self, os.path.join(ROOT, "tests", "fixtures", FIXTURE))

    def test_recon_loads_pack(self):
        assert_recon_loads(self, FIXTURE, "go-web")

    def test_routes_of_each_router_are_listed_and_lookalike_calls_are_not(self):
        source = "\n".join([
            'mux.HandleFunc("GET /notes/{id}", read)', 'http.Handle("/static/", files)',
            'r.GET("/gin/:id", show)', 'e.POST("/echo", save)', 'r.Delete("/chi/{id}", drop)',
            'app.Get("/fiber", list)', 'r.HandleFunc("/webhooks/pay", pay).Methods("POST")',
            'v := r.Header.Get("Accept")', 'q := values.Get("page")', 'http.Get("https://example.com/x")',
            '// r.GET("/commented", h)'])
        found = [(e["kind"], e["label"]) for e in coverage.discover("main.go", source)]
        self.assertEqual(found, [
            ("route", "GET /notes/{id}"), ("route", "ANY /static/"), ("route", "GET /gin/:id"),
            ("route", "POST /echo"), ("route", "DELETE /chi/{id}"), ("route", "GET /fiber"),
            ("webhook", "ANY /webhooks/pay")])
        self.assertEqual(coverage.discover("main_test.go", source), [])

    def test_route_patterns_stay_fast_on_hostile_lines(self):
        start = time.time()
        for line in ('.Handle("' + "/" * 100000, '.Handle("' + "A" * 100000, 'r.GET("/' + "a" * 100000):
            coverage.discover("main.go", line)
        self.assertLess(time.time() - start, 5)

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_scanner_matches_answer_key(self):
        score_scanner(self, FIXTURE, ["core", "go-web"])


if __name__ == "__main__":
    unittest.main()
