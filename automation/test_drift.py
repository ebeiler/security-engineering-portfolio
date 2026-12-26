"""Compare synthetic TF-001 evidence without accessing Docker or live reports."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest

import drift
import evidence
from check_nginx import Finding
from test_check_nginx import IsolatedScannerTest


def report(changes=None):
    states = dict.fromkeys(sorted(drift.REQUIRED), "PASS")
    states.update(changes or {})
    rows = [Finding(key, key, status, "") for key, status in states.items() if status]
    return evidence.build_evidence(rows, states["NGX-05"] == "PASS",
                                   0 if all(row.status == "PASS" for row in rows) else 1)


def save(data):
    path, digest = evidence.save_evidence(data)
    evidence.save_checksum(path, digest)
    return path


class DriftTests(IsolatedScannerTest):
    def setUp(self):
        super().setUp()
        self.old = save(report())

    def check(self, current, code, *messages):
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            actual = drift.main([str(self.old), str(current)])
        text = output.getvalue()
        self.assertEqual(actual, code, text)
        self.assertIn("Gate ALLOW" if code == 0 else "Gate BLOCK", text)
        self.assertEqual(text.count("Gate "), 1)
        for message in messages:
            self.assertIn(message, text)
        if code == 2:
            self.assertNotIn("Compliance:", text)

    def test_order_and_timestamp(self):
        data = report()
        data["timestamp"] = "2030-01-01T00:00:00+00:00"
        data["findings"].reverse()
        self.check(save(data), 0, "No control status changes")

    def test_simulated_regression(self):
        data = report({"NGX-04": "FAIL", "NGX-05": "FAIL", "NGX-11": "UNKNOWN"})
        self.check(save(data), 1, "NGX-04 | PASS -> FAIL | REGRESSION",
                   "NGX-05 | PASS -> FAIL | REGRESSION", "EVIDENCE GAP",
                   "100.00% -> 75.00%", "100.00% -> 91.67%")

    def test_remediation(self):
        self.old = save(report({"NGX-04": "FAIL", "NGX-11": "UNKNOWN"}))
        self.check(save(report()), 0, "REMEDIATION", "COMPLIANCE VERIFIED")

    def test_unknown_transitions(self):
        self.old = save(report({"NGX-01": "UNKNOWN", "NGX-02": "FAIL"}))
        self.check(save(report({"NGX-01": "FAIL", "NGX-02": "UNKNOWN"})),
                   1, "FAILURE CONFIRMED", "EVIDENCE GAP")

    def test_unchanged_nonpass_blocks(self):
        for status in ("FAIL", "UNKNOWN"):
            data = report({"NGX-04": status})
            self.old = save(data)
            self.check(save(data), 1, "No control status changes")

    def test_control_inventory(self):
        self.check(save(report({"NGX-13": "PASS"})), 0, "ADDED")
        missing = report({"NGX-12": None})
        self.check(save(missing), 1, "NGX-12", "MISSING")
        self.old = save(missing)
        self.check(save(missing), 1, "MISSING")

    def test_explicit_block_preserved(self):
        self.check(save(dict(report(), gate="BLOCK")), 1)

    def test_bad_metadata(self):
        for change in ({"assessment_id": "TF-002"}, {"target": "other"},
                       {"timestamp": None}, {"findings": []}, {"findings": {}},
                       {"gate": True}, {"opa_decision": "DENY"}, {"summary": []}):
            with self.subTest(change=change):
                self.check(save(dict(report(), **change)), 2)

    def test_duplicate_and_invalid_findings(self):
        for change in ({"control_id": "NGX-02"}, {"status": True},
                       {"control_id": "invalid"}, {"status": "SKIPPED"}):
            data = report()
            data["findings"][0].update(change)
            self.check(save(data), 2)

    def test_summary_mismatch(self):
        for value in (False, 1):
            data = report()
            data["summary"]["failed"] = value
            self.check(save(data), 2)

    def test_tampered_reports(self):
        current = save(report())
        current.write_bytes(current.read_bytes() + b" ")
        self.check(current, 2)
        self.old.write_bytes(b"{}")
        self.check(save(report()), 2)

    def test_checksum_binding(self):
        current = save(report())
        sidecar = current.with_suffix(".json.sha256")
        sidecar.write_text(sidecar.read_text().replace(current.name, "other.json"))
        self.check(current, 2)

    def test_missing_and_symlinked_checksum(self):
        current = save(report())
        sidecar = current.with_suffix(".json.sha256")
        real = sidecar.rename(self.reports / "other")
        self.check(current, 2)
        sidecar.symlink_to(real)
        self.check(current, 2)

    def test_permissions(self):
        current = save(report())
        current.chmod(0o644)
        self.check(current, 2)
        current.chmod(0o600)
        self.reports.chmod(0o750)
        self.check(current, 2)

    def test_invalid_json_and_duplicate_keys(self):
        duplicate = b'{"gate":"BLOCK",' + json.dumps(report()).encode()[1:]
        for raw in (b"{", duplicate):
            with self.assertRaises(ValueError):
                drift.parse_report(raw)


if __name__ == "__main__":
    unittest.main()
