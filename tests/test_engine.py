import os, unittest
os.environ["APEXSEC_ALLOW_LOCAL"] = "1"
from scanner import engine, checks


class P:  # minimal page stub
    def __init__(self, html):
        self.text = html; self.url = "https://x.test/"; self.headers = {"content-type": "text/html"}


class Scoring(unittest.TestCase):
    def test_empty_is_100(self):
        self.assertEqual(engine.combine([]), 100)

    def test_monotonic_and_bounded(self):
        a = engine.combine([engine.weight(5, "high")])
        b = engine.combine([engine.weight(5, "high"), engine.weight(5, "high")])
        self.assertTrue(0 <= b < a < 100)

    def test_many_lows_do_not_zero(self):
        self.assertGreater(engine.combine([engine.weight(2, "high")] * 10), 30)

    def test_critical_drops_hard(self):
        self.assertLessEqual(engine.combine([engine.weight(9.1, "high")]), 55)

    def test_confidence_lowers_penalty(self):
        self.assertGreater(engine.combine([engine.weight(7, "low")]), engine.combine([engine.weight(7, "high")]))

    def test_severity_bands(self):
        self.assertEqual([engine.severity_of(x) for x in (9.1, 7.5, 5.3, 2.0)], ["critical", "high", "medium", "low"])


class Detection(unittest.TestCase):
    def test_outdated_jquery(self):
        f = checks.check_libs(P('<script src="https://cdn.x/jquery-1.12.4.min.js"></script>'))
        self.assertEqual(f[0]["id"], "outdated-lib")
        self.assertEqual(f[0]["params"]["lib"], "jQuery")

    def test_modern_jquery_ok(self):
        self.assertEqual(checks.check_libs(P('<script src="/js/jquery-3.7.1.min.js"></script>')), [])

    def test_bootstrap_boundary(self):
        self.assertTrue(checks.check_libs(P('<link href="/bootstrap-4.3.0.css">')))
        self.assertFalse(checks.check_libs(P('<link href="/bootstrap-4.3.1.css">')))

    def test_csp_analysis(self):
        self.assertTrue(checks.analyze_csp("script-src 'self' 'unsafe-inline'"))
        self.assertEqual(checks.analyze_csp("default-src 'self'; script-src 'self'"), [])

    def test_registrable_domain(self):
        self.assertEqual(checks._registrable("www.example.com"), "example.com")
        self.assertEqual(checks._registrable("a.b.example.co.uk"), "example.co.uk")

    def test_catalog_complete(self):
        from scanner.catalog import CATALOG, META
        self.assertEqual(set(CATALOG), set(META))

    def test_roadmap_orders_by_gain(self):
        raw = [checks.F("exp-env", path="/.env"), checks.F("referrer-missing")]
        items = [engine.render(f, "fix") for f in raw]
        score, cats, road, after3 = engine.analyse(items)
        self.assertEqual(road[0]["id"], "exp-env")
        self.assertEqual(after3, 100)


if __name__ == "__main__":
    unittest.main()
