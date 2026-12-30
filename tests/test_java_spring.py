import os
import sys
import time
import unittest

from pack_fixture import ROOT, SEMGREP, assert_neutral, assert_recon_loads, score_scanner

sys.path.insert(0, os.path.join(ROOT, "scripts"))
from lib import coverage  # noqa: E402

FIXTURE = "java-spring-app"

CONTROLLER = """
@RestController
@RequestMapping("/orders")
@Validated
public class OrderController {
    @GetMapping
    List<Order> all() {
    }
    @PostMapping(value = "/{id}/pay", consumes = "application/json")
    void pay(@RequestParam(value = "to") String to) {
    }
    @RequestMapping(
        path = {"/old", "/older"},
        method = RequestMethod.PUT)
    void old() {
    }
    @DeleteMapping(produces = "text/plain")
    void clear() {
    }
    // @GetMapping("/commented")
    @Scheduled(cron = "0 0 * * * *")
    public void sweep() {
    }
}
@RestController
@RequestMapping(path = "webhooks")
class Hooks {
    @PostMapping("pay")
    void pay() {
    }
}
"""


class JavaSpringPackTest(unittest.TestCase):
    def test_fixture_is_neutral(self):
        assert_neutral(self, os.path.join(ROOT, "tests", "fixtures", FIXTURE))

    def test_recon_loads_pack(self):
        assert_recon_loads(self, FIXTURE, "java-spring")

    def test_routes_include_the_controller_path(self):
        found = [(e["kind"], e["label"]) for e in coverage.discover("src/main/java/Orders.java", CONTROLLER)]
        self.assertEqual(found, [
            ("route", "GET /orders"), ("route", "POST /orders/{id}/pay"), ("route", "PUT /orders/old"),
            ("route", "DELETE /orders"), ("job", "Scheduled sweep"), ("webhook", "POST /webhooks/pay")])
        self.assertEqual(coverage.discover("src/test/java/OrdersTest.java", CONTROLLER), [])

    def test_kotlin_routes(self):
        source = '@RequestMapping("/api")\nclass Api {\n    @GetMapping(value = ["/items"])\n    fun items() = 1\n}'
        self.assertEqual([e["label"] for e in coverage.discover("Api.kt", source)], ["GET /api/items"])

    def test_route_patterns_stay_fast_on_hostile_lines(self):
        start = time.time()
        for line in ('@GetMapping("' + "/" * 100000, "@GetMapping(" * 20000, "@GetMapping(value" + " " * 100000,
                     "@GetMapping(" + "value = { " * 20000, " " * 100000 + "@", "@Scheduled\n" + "a" * 100000):
            coverage.discover("A.java", line)
        self.assertLess(time.time() - start, 5)

    @unittest.skipUnless(SEMGREP, "Semgrep is needed to scan pack rules")
    def test_scanner_matches_answer_key(self):
        score_scanner(self, FIXTURE, ["core", "java-spring"])


if __name__ == "__main__":
    unittest.main()
