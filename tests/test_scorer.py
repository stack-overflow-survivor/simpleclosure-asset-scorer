import io
import json
import unittest
from contextlib import redirect_stdout

from simpleclosure_asset_scorer import AssetExport, make_asset, scan_text, score_asset
from simpleclosure_asset_scorer.cli import main as cli_main


def small_asset(files, **kwargs):
    return AssetExport(name="test asset", files=files, **kwargs)


class ScanTests(unittest.TestCase):
    def test_secret_assignment_flagged_without_value(self):
        findings = scan_text("src/config.py", 'api_token = "SYNTHETIC_TOKEN_VALUE_0001"\n')
        self.assertEqual([(f.kind, f.path) for f in findings],
                         [("secret", "src/config.py")])

    def test_placeholder_and_decoys_not_flagged(self):
        text = ('token_count = 42\npassword_hint = "choose a strong password"\n'
                'api_key = "changeme1234"\nsupport = "noreply@example.com"\n')
        self.assertEqual(scan_text("src/settings.py", text), [])

    def test_pii_kinds_counted(self):
        text = "mail fake.person@example.com call 555-010-1234 account CUST-7001"
        kinds = sorted(f.kind for f in scan_text("workspace/ops", text))
        self.assertEqual(kinds, ["pii_customer_id", "pii_email", "pii_phone"])

    def test_short_customer_id_not_flagged(self):
        self.assertEqual(scan_text("workspace/ops", "ticket CUST-12 closed"), [])


class ScoringTests(unittest.TestCase):
    def test_clean_asset_is_ready(self):
        asset, labels = make_asset(11, "clean")
        report = score_asset(asset)
        self.assertEqual(labels, [])
        self.assertEqual(report["decision"], "ready")
        self.assertEqual(report["scan"]["secret_count"], 0)
        self.assertEqual(report["scan"]["pii_count"], 0)

    def test_risky_asset_is_blocked(self):
        asset, labels = make_asset(12, "risky")
        report = score_asset(asset)
        self.assertTrue(labels)
        self.assertEqual(report["decision"], "blocked")
        self.assertGreater(report["scan"]["secret_count"], 0)

    def test_clean_scores_above_risky(self):
        clean, _ = make_asset(21, "clean")
        risky, _ = make_asset(22, "risky")
        self.assertGreater(score_asset(clean)["buyer_readiness_score"],
                           score_asset(risky)["buyer_readiness_score"])

    def test_vendor_and_generated_excluded(self):
        asset, _ = make_asset(13, "risky")
        report = score_asset(asset)
        reasons = {entry["reason"] for entry in report["manifest"]["excluded_files"]}
        self.assertIn("vendor", reasons)
        self.assertIn("generated", reasons)

    def test_duplicates_detected_and_excluded(self):
        content = '"""Module."""\n\nvalue = 1\n'
        asset = small_asset([
            {"path": "src/a.py", "content": content},
            {"path": "src/b.py", "content": content},
        ])
        report = score_asset(asset)
        self.assertEqual(report["duplicate_files"], ["src/b.py"])
        self.assertEqual(report["size"]["included_files"], 1)

    def test_language_mix_and_test_ratio(self):
        asset = small_asset([
            {"path": "src/a.py", "content": '"""A."""\n' + "x = 1\n" * 9},
            {"path": "tests/test_a.py", "content": "y = 2\n" * 5},
            {"path": "web/app.js", "content": "const a = 1;\n" * 4},
        ])
        report = score_asset(asset)
        self.assertIn("Python", report["language_mix_lines"])
        self.assertIn("JavaScript", report["language_mix_lines"])
        self.assertGreater(report["test_ratio"], 0)

    def test_documentation_coverage(self):
        asset = small_asset([
            {"path": "src/a.py", "content": '"""Documented."""\nx = 1\n'},
            {"path": "src/b.py", "content": "y = 2\n"},
        ])
        self.assertEqual(score_asset(asset)["documentation_coverage"], 0.5)

    def test_license_flags(self):
        missing = score_asset(small_asset([{"path": "src/a.py", "content": "x = 1\n"}]))
        self.assertIn("missing_license", missing["license_flags"])
        gpl = score_asset(small_asset([
            {"path": "src/a.py", "content": "x = 1\n"},
            {"path": "LICENSE", "content": "GNU GENERAL PUBLIC LICENSE\nGPL\n"},
        ]))
        self.assertIn("blocked_license", gpl["license_flags"])
        mit = score_asset(small_asset([
            {"path": "src/a.py", "content": "x = 1\n"},
            {"path": "LICENSE", "content": "MIT License\n"},
        ]))
        self.assertEqual(mit["license"], "MIT")
        self.assertEqual(mit["license_flags"], [])

    def test_linkage_signal(self):
        asset = small_asset(
            [{"path": "src/a.py", "content": "x = 1\n"}],
            issues=[{"id": 1, "title": "Bug", "body": ""},
                    {"id": 2, "title": "Gap", "body": ""}],
            pull_requests=[
                {"id": 10, "title": "Fix", "body": "Fixes #1", "merged": True,
                 "linked_issues": []},
                {"id": 11, "title": "Cleanup", "body": "No reference",
                 "merged": True, "linked_issues": []},
            ],
        )
        linkage = score_asset(asset)["linkage"]
        self.assertEqual(linkage["ratio"], 0.5)
        self.assertEqual(linkage["resolved_issues"], 1)

    def test_completeness_against_buyer_spec(self):
        asset, _ = make_asset(31, "clean")
        strict = score_asset(asset, {"min_source_files": 500})
        self.assertFalse(strict["completeness"]["checks"]["min_source_files"])
        self.assertLess(strict["completeness"]["score"], 1.0)

    def test_price_factor_breakdown_multiplies_out(self):
        asset, _ = make_asset(41, "clean")
        report = score_asset(asset)
        product = 1.0
        for value in report["price_factor_breakdown"].values():
            product *= value
        self.assertAlmostEqual(product, report["price_factor"], places=3)

    def test_manifest_hashes_and_no_secret_values(self):
        asset, _ = make_asset(51, "risky")
        report = score_asset(asset)
        manifest_text = json.dumps(report["manifest"])
        self.assertNotIn("SYNTHETIC_TOKEN_VALUE", manifest_text)
        self.assertNotIn("example.com", manifest_text)
        self.assertEqual(len(report["manifest"]["manifest_sha256"]), 64)
        for entry in report["manifest"]["included_files"]:
            self.assertEqual(len(entry["sha256"]), 64)

    def test_manifest_hash_is_deterministic(self):
        asset, _ = make_asset(61, "clean")
        first = score_asset(asset)["manifest"]["manifest_sha256"]
        second = score_asset(asset)["manifest"]["manifest_sha256"]
        self.assertEqual(first, second)

    def test_synthetic_generation_is_deterministic(self):
        first, first_labels = make_asset(71, "risky")
        second, second_labels = make_asset(71, "risky")
        self.assertEqual([f["path"] for f in first.files],
                         [f["path"] for f in second.files])
        self.assertEqual(first_labels, second_labels)

    def test_empty_asset_scores_without_crashing(self):
        report = score_asset(small_asset([]))
        self.assertEqual(report["size"]["total_files"], 0)
        self.assertIn(report["decision"], ("review", "blocked"))

    def test_cli_demo_prints_counts_not_values(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli_main(["--profile", "risky", "--seed", "5"])
        output = buffer.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Scan counts:", output)
        self.assertNotIn("SYNTHETIC_TOKEN_VALUE", output)
        self.assertNotIn("example.com", output)


if __name__ == "__main__":
    unittest.main()
