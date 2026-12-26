"""Offline TF-001 report and integrity tests using a temporary home."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from check_nginx import Finding
import evidence


class ReportTests(unittest.TestCase):
    def test_mixed_results(self):
        findings = [
            Finding("NGX-01", "Rootless", "PASS", ""),
            Finding("NGX-05", "Privileged", "FAIL", "Disable privileged mode"),
            Finding("NGX-09", "Memory", "UNKNOWN", "Check limits"),
        ]
        report = evidence.build_evidence(findings, False, 1)
        self.assertEqual(report["summary"], {
            "total": 3, "passed": 1, "failed": 1, "unknown": 1,
            "compliance_percentage": 33.33, "coverage_percentage": 66.67,
        })
        self.assertEqual(report["findings"][1], {
            "control_id": "NGX-05", "name": "Privileged", "status": "FAIL",
            "remediation": "Disable privileged mode",
        })
        self.assertEqual(report["opa_decision"], "DENY")
        self.assertEqual(report["gate"], "BLOCK")
        self.assertEqual(datetime.fromisoformat(report["timestamp"]).utcoffset(), timedelta(0))

    def test_all_pass(self):
        findings = [Finding("NGX-05", "Privileged", "PASS", "")]
        report = evidence.build_evidence(findings, True, 0)
        self.assertEqual(report["summary"]["compliance_percentage"], 100)
        self.assertEqual(report["gate"], "ALLOW")

    def test_scanner_error_blocks_even_with_opa_allow(self):
        findings = [Finding("NGX-05", "Privileged", "FAIL", "")]
        report = evidence.build_evidence(findings, True, 2)
        self.assertEqual(report["opa_decision"], "ALLOW")
        self.assertEqual(report["gate"], "BLOCK")

    def test_empty_assessment_rejected(self):
        with self.assertRaises(ValueError):
            evidence.build_evidence([], False, 2)


class StorageTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        home = patch.object(Path, "home", return_value=self.home)
        home.start()
        self.addCleanup(home.stop)
        self.directory = self.home / "security-evidence"
        self.directory.mkdir(mode=0o700)
        self.directory.chmod(0o700)
        self.report = {"status": "PASS"}

    def test_round_trip_and_private_modes(self):
        for mask in (0o002, 0o777):
            with self.subTest(mask=oct(mask)):
                previous = os.umask(mask)
                try:
                    path, digest = evidence.save_evidence(self.report)
                    checksum = evidence.save_checksum(path, digest)
                finally:
                    os.umask(previous)
                self.assertEqual(path.parent, self.directory)
                self.assertRegex(path.name, r"^TF-001_\d{8}T\d{12}Z\.json$")
                self.assertEqual(checksum, path.with_suffix(".json.sha256"))
                for file in (path, checksum):
                    self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
                self.assertEqual(json.loads(path.read_bytes()), self.report)
                self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
                self.assertEqual(checksum.read_text(), f"{digest}  {path.name}\n")
                self.assertTrue(evidence.verify_evidence(path, digest))

    def test_content_and_whitespace_changes(self):
        path, digest = evidence.save_evidence(self.report)
        original = path.read_bytes()
        for changed in (original.replace(b"PASS", b"FAIL"), original + b" "):
            with self.subTest(changed=changed):
                path.write_bytes(changed)
                self.assertFalse(evidence.verify_evidence(path, digest))
                with self.assertRaises(ValueError):
                    evidence.save_checksum(path, digest)
                self.assertFalse(path.with_suffix(".json.sha256").exists())

    def test_collisions_preserve_both_files(self):
        with patch("evidence.datetime") as clock:
            clock.now.return_value = datetime(2026, 1, 1, tzinfo=timezone.utc)
            path, digest = evidence.save_evidence(self.report)
            checksum = evidence.save_checksum(path, digest)
            with self.assertRaises(FileExistsError):
                evidence.save_evidence({"status": "FAIL"})
            with self.assertRaises(FileExistsError):
                evidence.save_checksum(path, digest)
        self.assertTrue(evidence.verify_evidence(path, digest))
        self.assertEqual(checksum.read_text(), f"{digest}  {path.name}\n")

    def test_missing_report(self):
        with self.assertRaises(FileNotFoundError):
            evidence.verify_evidence(self.directory / "missing.json", "0" * 64)

    def test_directory_mode_and_owner(self):
        self.directory.chmod(0o750)
        with self.assertRaises(PermissionError):
            evidence.save_evidence(self.report)
        self.directory.chmod(0o700)
        with patch("evidence.os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(PermissionError):
                evidence.save_evidence(self.report)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_missing_and_symlinked_directory(self):
        real = self.directory.rename(self.home / "real")
        with self.assertRaises(FileNotFoundError):
            evidence.save_evidence(self.report)
        self.directory.symlink_to(real, target_is_directory=True)
        with self.assertRaises(OSError):
            evidence.save_evidence(self.report)
        self.assertEqual(list(real.iterdir()), [])

    def test_report_and_checksum_symlinks(self):
        path, digest = evidence.save_evidence(self.report)
        link = self.directory / "link.json"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            evidence.verify_evidence(link, digest)
        with self.assertRaises(OSError):
            evidence.save_checksum(link, digest)
        path.with_suffix(".json.sha256").symlink_to(path)
        with self.assertRaises(FileExistsError):
            evidence.save_checksum(path, digest)
        self.assertTrue(evidence.verify_evidence(path, digest))


if __name__ == "__main__":
    unittest.main()
