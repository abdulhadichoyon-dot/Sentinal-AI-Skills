import unittest

from sentinel_core.coverage import DOMAINS, build_coverage_ledger


class CoverageLedgerTests(unittest.TestCase):
    def test_unknown_domains_are_not_silently_not_applicable(self):
        ledger = build_coverage_ledger("run-a", applicable_domains=[])
        self.assertEqual(len(ledger["units"]), 20)
        self.assertEqual({u["state"] for u in ledger["units"]}, {"deferred"})

    def test_owner_reason_is_required_for_not_applicable(self):
        with self.assertRaises(ValueError):
            build_coverage_ledger("run-b", [], not_applicable_reasons={"web-application": "  "})

    def test_covered_domain_must_be_applicable(self):
        with self.assertRaises(ValueError):
            build_coverage_ledger("run-c", [], covered_domains=["api"])

    def test_unknown_domain_is_rejected(self):
        with self.assertRaises(ValueError):
            build_coverage_ledger("run-d", ["made-up-domain"])

    def test_explicit_not_applicable_domain_is_recorded(self):
        ledger = build_coverage_ledger(
            "run-e", [], not_applicable_reasons={"physical-environmental": "Owner confirmed no physical assets in scope"}
        )
        states = {u["domain"]: u["state"] for u in ledger["units"]}
        self.assertEqual(states["physical-environmental"], "not_applicable")
        self.assertTrue(all(d in states for d in DOMAINS))


if __name__ == "__main__":
    unittest.main()
