"""Offline comparison trust and coverage tests; all data is synthetic."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
import json
import subprocess
import sys
import tempfile

from auditor.review import run_review, compare, report_json
from auditor.report_io import load_report, MAX_REPORT_BYTES
from auditor.scope import MAX_BYTES


def resummarize(report):
    report["summary"] = dict(Counter(row["state"] for row in report["findings"]))


class ComparisonInventoryTests(TestCase):
    def setUp(self):
        self.original = run_review()
        self.copy = deepcopy(self.original)

    def corrupt(self, condition):
        self.copy["findings"] = [row for row in self.copy["findings"] if not condition(row)]
        resummarize(self.copy)

    def test_reject_missing_baseline_with_consistent_summary(self):
        self.corrupt(lambda row: row["page"] == "Document 01" and row["check"] == "HSTS")
        with self.assertRaisesRegex(ValueError, "required"):
            compare(self.original, self.copy)

    def test_reject_truncated_csp_policy(self):
        self.corrupt(lambda row: row["page"] == "Document 01" and row["check"] == "CSP base-uri")
        with self.assertRaisesRegex(ValueError, "CSP"):
            compare(self.original, self.copy)

    def test_reject_incompatible_csp_branches(self):
        missing_policy = next(row for row in self.copy["findings"] if row["check"] == "CSP enforcement")
        extra = dict(missing_policy, page="Document 01")
        self.copy["findings"].append(extra)
        resummarize(self.copy)
        with self.assertRaisesRegex(ValueError, "CSP"):
            compare(self.original, self.copy)

    def test_reject_missing_sample_consistency(self):
        self.corrupt(lambda row: row["page"] == "Sample")
        with self.assertRaisesRegex(ValueError, "sample"):
            compare(self.original, self.copy)

    def test_reject_invalid_single_document_sample(self):
        self.copy.update(mode="authorized public HTTPS", origin="https://fixture.example")
        self.copy["documents"].pop()
        self.corrupt(lambda row: row["page"] == "Document 02")
        with self.assertRaisesRegex(ValueError, "sample"):
            compare(self.copy, self.copy)

    def test_valid_single_document_without_sample(self):
        self.copy.update(mode="authorized public HTTPS", origin="https://fixture.example")
        self.copy["documents"].pop()
        self.corrupt(lambda row: row["page"] in ("Document 02", "Sample"))
        self.assertEqual(compare(self.copy, self.copy)["changed"], [])

    def test_certificate_metadata_can_be_unavailable(self):
        self.corrupt(lambda row: row["page"] == "Document 01" and row["check"] == "Certificate lifetime")
        self.assertEqual(compare(self.copy, self.copy)["changed"], [])

    def test_reject_inconsistent_synthetic_count(self):
        self.copy["documents"].pop()
        self.corrupt(lambda row: row["page"] in ("Document 02", "Sample"))
        with self.assertRaisesRegex(ValueError, "synthetic coverage"):
            compare(self.copy, self.copy)

    def test_reject_invalid_body_sizes_and_status(self):
        doc = self.copy["documents"][0]
        for key, invalid in [
            ("body_bytes", -1), ("body_bytes", MAX_BYTES+1), ("body_bytes", 12.5),
            ("body_bytes", True), ("http_status", 200.0),
        ]:
            with self.subTest(key=key, invalid=invalid):
                previous = doc[key]
                doc[key] = invalid
                with self.assertRaises(ValueError):
                    compare(self.copy, self.copy)
                doc[key] = previous

    def test_reject_missing_or_malformed_hash(self):
        doc = self.copy["documents"][0]
        for bad in ("A"*64, "0"*63, "z"*64, None):
            with self.subTest(digest_type=type(bad).__name__):
                doc["sha256"] = bad
                with self.assertRaisesRegex(ValueError, "metadata"):
                    compare(self.copy, self.copy)
        doc.pop("sha256")
        with self.assertRaisesRegex(ValueError, "metadata"):
            compare(self.copy, self.copy)

    def test_reject_unknown_or_non_origin_identity(self):
        for mode, origin in [
            ("nonsense", "https://fixture.example"),
            ("synthetic fixture", "https://other.example"),
            ("authorized public HTTPS", "https://fixture.example/about"),
            ("authorized public HTTPS", "https://fixture.example:443"),
            ("authorized public HTTPS", "https://fixture.example?query=x"),
        ]:
            with self.subTest(mode=mode, origin=origin):
                self.copy.update(mode=mode, origin=origin)
                with self.assertRaises(ValueError):
                    compare(self.copy, self.copy)

    def test_earlier_schema_one_report_still_comparable(self):
        for doc in self.copy["documents"]:
            del doc["markup_complete"]
        result = compare(self.original, self.copy)
        self.assertEqual(result["changed"], [])
        self.assertIn("does not authenticate", result["note"])

    def test_comparison_does_not_use_network(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("Offline only")), patch(
            "socket.create_connection", side_effect=AssertionError("Offline only")
        ):
            self.copy.update(mode="authorized public HTTPS", origin="https://fixture.example")
            self.assertEqual(compare(self.copy, self.copy)["changed"], [])

    def test_real_aggregate_change_still_reported(self):
        row = next(x for x in self.copy["findings"] if x["check"] == "HSTS")
        row["state"] = "Review" if row["state"] != "Review" else "Observed"
        resummarize(self.copy)
        rows = compare(self.original, self.copy)["changed"]
        self.assertEqual({x["check"] for x in rows}, {"HSTS"})


class LocalReportLoaderTests(TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "report.json"

    def write(self, data):
        self.path.write_bytes(data)

    def test_exported_fixture_round_trip(self):
        fixture = run_review()
        self.write(report_json(fixture).encode("utf-8"))
        self.assertEqual(load_report(self.path), fixture)

    def test_size_limit_is_enforced_by_actual_read(self):
        self.write(b" " * (MAX_REPORT_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "large"):
            load_report(self.path)

    def test_rejects_duplicate_fields_at_each_depth(self):
        for data in (b'{"status":"partial","status":"complete"}',
                     b'{"documents":[{"id":1,"id":2}]}',
                     b'{"a":{"check":"one","check":"two"}}'):
            with self.subTest(length=len(data)):
                self.write(data)
                with self.assertRaisesRegex(ValueError, "Duplicate"):
                    load_report(self.path)

    def test_rejects_nonfinite_or_overflowing_numeric_values(self):
        for value in (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-1e999"):
            self.write(b'{"value":'+value+b'}')
            with self.assertRaisesRegex(ValueError, "numeric"):
                load_report(self.path)

    def test_rejects_non_object_utf8_and_excess_nesting(self):
        for data in (b"[]", b'"report"', b'{"x":"\xff"}', b"["*4000+b"]"*4000):
            with self.subTest(length=len(data)):
                self.write(data)
                with self.assertRaises(ValueError):
                    load_report(self.path)

    def test_cli_rejects_ambiguous_json_without_echoing_input(self):
        self.write(b'{"status":"complete","status":"UNTRUSTED_SENTINEL"}')
        command = [
            sys.executable, "-m", "auditor", "--compare", str(self.path), str(self.path)
        ]
        result = subprocess.run(command, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("UNTRUSTED_SENTINEL", result.stderr)
        self.assertNotIn("UNTRUSTED_SENTINEL", result.stdout)

    def test_gui_compare_rejects_before_altering_prior_output(self):
        # Exercise the actual comparison handler without requiring a display.
        # Native Tk widget smoke remains in Linux CI under Xvfb.
        try:
            from auditor.gui import Console
        except ImportError:
            self.skipTest("Tkinter unavailable; native CI smoke covers GUI comparison.")
        self.write(b'{"schema":1,"schema":2}')
        app = SimpleNamespace(clear=Mock(), log=Mock(), report_box=object())
        with patch("auditor.gui.filedialog.askopenfilenames", return_value=[self.path, self.path]), patch(
            "auditor.gui.messagebox.showerror"
        ) as error:
            Console.diff(app)
        error.assert_called_once()
        app.clear.assert_not_called()
        app.log.assert_not_called()

    def test_gui_compare_renders_success_from_bounded_loader(self):
        try:
            from auditor.gui import Console
        except ImportError:
            self.skipTest("Tkinter unavailable; native CI smoke covers GUI comparison.")
        self.write(report_json(run_review()).encode("utf-8"))
        app = SimpleNamespace(clear=Mock(), log=Mock(), report_box=object())
        with patch("auditor.gui.filedialog.askopenfilenames", return_value=[self.path, self.path]), patch(
            "auditor.gui.messagebox.showerror"
        ) as error:
            Console.diff(app)
        error.assert_not_called()
        app.clear.assert_called_once_with(app.report_box)
        self.assertTrue(any("No aggregate check-state changes." in x.args for x in app.log.call_args_list))
