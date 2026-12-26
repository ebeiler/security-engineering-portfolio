"""Exercise the scanner entry point offline with simulated Docker and OPA calls."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

from test_check_nginx import IsolatedScannerTest, baseline, opa_reply

SCANNER = Path(__file__).with_name("check_nginx.py")
MARKER = "synthetic-private-detail"


class GateRegression(IsolatedScannerTest):
    def setUp(self):
        super().setUp()
        self.data = baseline()
        del self.data["rootless"]  # Derived from the separate Docker info response.

    def verify(self, reply, code, reason):
        def completed(obj):
            return subprocess.CompletedProcess([], 0, json.dumps(obj))

        if isinstance(reply, dict):
            reply = completed(reply)
        out, err = StringIO(), StringIO()
        with patch("subprocess.run") as run, redirect_stdout(out), redirect_stderr(err):
            run.side_effect = [completed(["name=rootless"]), completed(self.data), reply]
            with self.assertRaises(SystemExit) as exit_context:
                runpy.run_path(str(SCANNER), run_name="__main__")

        self.assertEqual(run.call_count, 3)
        info, inspect, opa = run.call_args_list
        self.assertEqual(info.args[0][:4], ["docker", "--context", "rootless", "info"])
        self.assertEqual(inspect.args[0][3:5], ["container", "inspect"])
        self.assertEqual(opa.args[0][-1], "data.playground.docker.allow")
        self.assertTrue(opa.kwargs["check"])
        self.assertEqual(opa.kwargs["timeout"], 15)
        expected = {k: v for k, v in self.data.items() if k == "Privileged"}
        self.assertEqual(json.loads(opa.kwargs["input"]), expected)

        self.assertEqual(exit_context.exception.code, code)
        output = out.getvalue() + err.getvalue()
        self.assertEqual(output.count("Gate "), 1)
        self.assertIn("Gate ALLOW" if code == 0 else "Gate BLOCK", output)
        self.assertIn(reason, err.getvalue() if code == 2 else out.getvalue())
        self.assertNotIn(MARKER, output)

    def test_compliant_baseline(self):
        self.verify(opa_reply(True), 0, "PASS 12 | FAIL 0 | UNKNOWN 0")
        self.check_report("ALLOW")

    def check_report(self, gate):
        import hashlib
        path, = self.reports.glob("*.json")
        data = path.read_bytes()
        self.assertEqual(json.loads(data)["gate"], gate)
        self.assertEqual(path.with_suffix(".json.sha256").read_text(),
                         f"{hashlib.sha256(data).hexdigest()}  {path.name}\n")

    def test_unsafe_storage_blocks(self):
        self.reports.chmod(0o750)
        self.verify(opa_reply(True), 2, "could not save or verify evidence")
        self.assertEqual(list(self.reports.iterdir()), [])

    def test_checksum_failure_blocks(self):
        with patch("evidence.save_checksum", side_effect=OSError(MARKER)):
            self.verify(opa_reply(True), 2, "could not save or verify evidence")

    def test_failed_verification_blocks(self):
        with patch("evidence.verify_evidence", return_value=False):
            self.verify(opa_reply(True), 2, "could not save or verify evidence")

    def test_blocked_assessment_saved(self):
        self.data["ReadonlyRootfs"] = False
        self.verify(opa_reply(True), 1, "Gate BLOCK")
        self.check_report("BLOCK")

    def test_privileged(self):
        self.data["Privileged"] = True
        self.verify(opa_reply(False), 1, "[FAIL] NGX-05")

    def test_missing_privileged(self):
        del self.data["Privileged"]
        self.verify(opa_reply(False), 1, "[UNKNOWN] NGX-05")

    def test_string_privileged(self):
        self.data["Privileged"] = "false"
        self.verify(opa_reply(False), 1, "[UNKNOWN] NGX-05")

    def test_memory_failure_despite_opa_allow(self):
        self.data["Memory"] = 512 * 1024 ** 2
        self.verify(opa_reply(True), 1, "[FAIL] NGX-09")

    def test_python_fail_opa_allow(self):
        self.data["Privileged"] = True
        self.verify(opa_reply(True), 2, "disagreement")

    def test_python_pass_opa_deny(self):
        self.verify(opa_reply(False), 2, "disagreement")

    def test_python_unknown_opa_allow(self):
        del self.data["Privileged"]
        self.verify(opa_reply(True), 2, "disagreement")

    def expect_error(self, reply):
        self.verify(reply, 2, "NGX-05 evaluation failed")

    def test_opa_unavailable(self):
        self.expect_error(FileNotFoundError(MARKER))

    def test_opa_timeout(self):
        self.expect_error(subprocess.TimeoutExpired("opa", 15))

    def test_opa_nonzero_exit(self):
        self.expect_error(subprocess.CalledProcessError(1, "opa", stderr=MARKER))

    def test_malformed_json(self):
        self.expect_error(subprocess.CompletedProcess([], 0, MARKER))

    def test_undefined_decision(self):
        self.expect_error({})

    def test_string_decision(self):
        self.expect_error(opa_reply("true"))

    def test_numeric_decision(self):
        self.expect_error(opa_reply(1))

    def test_null_decision(self):
        self.expect_error(opa_reply(None))

    def test_empty_result(self):
        self.expect_error({"result": []})

    def test_multiple_results(self):
        self.expect_error({"result": opa_reply(True)["result"] * 2})

    def test_error_alongside_allow(self):
        self.expect_error(dict(opa_reply(True), errors=[MARKER]))
