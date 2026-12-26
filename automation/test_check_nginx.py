import io
from pathlib import Path
import json
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_nginx as scanner


def baseline():
    return dict(
        rootless=True, Running=True, User="101", ReadonlyRootfs=True,
        Privileged=False, CapDrop=["ALL"], CapAdd=None,
        SecurityOpt=["no-new-privileges:true"],
        Tmpfs={"/tmp": "rw,noexec,nosuid,nodev,size=16m,mode=1777"},
        Memory=134217728, MemorySwap=268435456, NanoCpus=500000000,
        LogConfig={"Type": "json-file", "Config": {"max-size": "10m", "max-file": "3"}},
        NetworkMode="bridge", PublishAllPorts=False,
        PortBindings={"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]},
    )


class IsolatedScannerTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = patch.object(Path, "home", return_value=Path(temp.name))
        home.start()
        self.addCleanup(home.stop)
        self.reports = Path(temp.name) / "security-evidence"
        self.reports.mkdir(mode=0o700)
        self.reports.chmod(0o700)


class TestScanner(IsolatedScannerTest):
    def run_cli(self, data, options=None, decision=False):
        data = data.copy()
        data.pop("rootless", None)
        if options is None:
            options = ["name=rootless"]
        with patch("subprocess.run") as run, patch("sys.stdout", new_callable=io.StringIO) as out:
            run.side_effect = [subprocess.CompletedProcess([], 0, json.dumps(item))
                               for item in (options, data)]
            with patch.object(scanner, "opa_allows", return_value=decision):
                code = scanner.main()
            args = run.call_args.args[0]
            self.assertEqual(args[:5], ["docker", "--context", "rootless", "container", "inspect"])
            self.assertNotIn(".Env", args[-2])
            return code, out.getvalue()

    def test_baseline(self):
        for caps in (None, []):
            code, out = self.run_cli(dict(baseline(), CapAdd=caps), decision=True)
            self.assertEqual(code, 0)
            self.assertIn("Verified compliance 12/12 (100.00%)", out)
            self.assertIn("Assessment coverage 12/12 (100.00%)", out)
            self.assertIn("Gate ALLOW", out)
        self.assertEqual([r.control for r in scanner.evaluate(baseline())],
                         [f"NGX-{i:02}" for i in range(1, 13)])

    def test_each_field_required(self):
        for key in baseline():
            with self.subTest(key=key):
                data = baseline()
                del data[key]
                issues = [r for r in scanner.evaluate(data) if r.status != "PASS"]
                self.assertEqual([r.status for r in issues], ["UNKNOWN"])
                self.assertIn(key, issues[0].action)

    def test_each_control_can_fail(self):
        violations = [
            dict(rootless=False), dict(Running=False), dict(User="0"),
            dict(ReadonlyRootfs=False), dict(Privileged=True), dict(CapAdd=["SYS_ADMIN"]),
            dict(SecurityOpt=[]),
            dict(Tmpfs={"/tmp": "rw,noexec,nosuid,nodev,size=16m,mode=1777,exec"}),
            dict(MemorySwap=-1), dict(NanoCpus=0),
            dict(LogConfig={"Type": "local", "Config": {"max-size": "10m", "max-file": "3"}}),
            dict(PortBindings={"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}),
        ]
        for i, change in enumerate(violations, 1):
            with self.subTest(change=change):
                results = scanner.evaluate(dict(baseline(), **change))
                issues = [r for r in results if r.status != "PASS"]
                self.assertEqual([(r.control, r.status) for r in issues], [(f"NGX-{i:02}", "FAIL")])
                self.assertTrue(issues[0].action)

    def test_executive_example(self):
        data = dict(baseline(), ReadonlyRootfs=False)
        del data["Privileged"]
        code, out = self.run_cli(data)
        self.assertEqual(code, 1)
        for text in ("[FAIL] NGX-04", "[UNKNOWN] NGX-05", "PASS 10 | FAIL 1 | UNKNOWN 1",
                     "10/12 (83.33%)", "11/12 (91.67%)", "Gate BLOCK"):
            self.assertIn(text, out)

    def test_unknown_alone_blocks(self):
        for value in (None, "false", 0, "sensitive detail"):
            code, out = self.run_cli(dict(baseline(), Privileged=value))
            self.assertEqual(code, 1)
            self.assertIn("PASS 11 | FAIL 0 | UNKNOWN 1", out)
            self.assertNotIn("sensitive detail", out)

    def test_failure_alone_blocks(self):
        code, out = self.run_cli(baseline(), options=["name=seccomp"], decision=True)
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] NGX-01", out)
        self.assertIn("Assessment coverage 12/12 (100.00%)", out)

    def test_missing_nested_evidence(self):
        data = baseline()
        del data["LogConfig"]["Config"]["max-size"]
        code, output = self.run_cli(data, decision=True)
        self.assertEqual(code, 1)
        self.assertIn("[UNKNOWN] NGX-11", output)
        data["LogConfig"]["Type"] = "local"
        code, output = self.run_cli(data, decision=True)
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] NGX-11", output)

    def test_no_usable_fields(self):
        code, out = self.run_cli({}, options="malformed")
        self.assertEqual(code, 1)
        self.assertIn("PASS 0 | FAIL 0 | UNKNOWN 12", out)
        self.assertIn("Assessment coverage 0/12 (0.00%)", out)

    def test_collection_errors(self):
        for error in [OSError("sensitive detail"), subprocess.TimeoutExpired("docker", 15),
                      subprocess.CompletedProcess([], 0, "invalid JSON")]:
            with patch("subprocess.run", side_effect=[error]), patch("sys.stderr", new_callable=io.StringIO) as err:
                self.assertEqual(scanner.main(), 2)
                self.assertIn("Gate BLOCK", err.getvalue())
                self.assertNotIn("sensitive detail", err.getvalue())


def opa_reply(value):
    return {"result": [{"expressions": [{"value": value}]}]}


class TestOpa(IsolatedScannerTest):
    def scan(self, evidence, response):
        with patch.object(scanner, "collect", return_value=evidence), \
                patch("subprocess.run") as run, \
                patch("sys.stdout", new_callable=io.StringIO) as out, \
                patch("sys.stderr", new_callable=io.StringIO) as err:
            if isinstance(response, Exception):
                run.side_effect = response
            else:
                run.return_value = subprocess.CompletedProcess(
                    [], 0, response if isinstance(response, str) else json.dumps(response))
            code = scanner.main()
            args, kwargs = run.call_args
            self.assertEqual(args[0][0], scanner.OPA)
            self.assertEqual(args[0][-1], "data.playground.docker.allow")
            self.assertTrue(kwargs["check"])
            self.assertEqual(kwargs["timeout"], 15)
            self.assertNotIn("private", out.getvalue() + err.getvalue())
            return code, out.getvalue() + err.getvalue(), json.loads(kwargs["input"])

    def test_six_policy_cases(self):
        for fields, status, decision in POLICY_CASES:
            with self.subTest(fields=fields):
                data = baseline()
                del data["Privileged"]
                data.update(fields, Env=["private"])
                code, output, sent = self.scan(data, opa_reply(decision))
                self.assertEqual(sent, fields)
                self.assertIn(f"[{status}] NGX-05", output)
                self.assertIn("Gate ALLOW" if decision else "Gate BLOCK", output)
                self.assertEqual(code, 0 if decision else 1)

    def test_disagreement_blocks_both_directions(self):
        for value in (True, False, None):
            evidence = dict(baseline(), Privileged=value)
            code, output, _ = self.scan(evidence, opa_reply(value is not False))
            self.assertEqual(code, 2)
            self.assertIn("disagreement", output)
            self.assertNotIn("Gate ALLOW", output)

    def test_opa_errors_block(self):
        with patch.object(scanner, "OPA", "relative/opa"), patch("subprocess.run") as run:
            with self.assertRaises(ValueError):
                scanner.opa_allows({"Privileged": False})
            run.assert_not_called()
        for response in (FileNotFoundError("private"), subprocess.TimeoutExpired("opa", 15),
                         subprocess.CalledProcessError(1, "opa", stderr="private"),
                         "private invalid JSON", {}, [], {"result": []},
                         {"result": [None]}, {"result": [{"expressions": []}]},
                         {"result": opa_reply(True)["result"] * 2},
                         dict(opa_reply(True), errors=["private"]),
                         opa_reply(1), opa_reply("true"), opa_reply(None)):
            with self.subTest(response=response):
                code, output, _ = self.scan(baseline(), response)
                self.assertEqual(code, 2)
                self.assertIn("Gate BLOCK", output)
                self.assertNotIn("Gate ALLOW", output)


POLICY_CASES = [
    ({"Privileged": False}, "PASS", True),
    ({"Privileged": True}, "FAIL", False),
    ({}, "UNKNOWN", False),
    ({"Privileged": None}, "UNKNOWN", False),
    ({"Privileged": "false"}, "UNKNOWN", False),
    ({"Privileged": 0}, "UNKNOWN", False),
]


@unittest.skipUnless(Path(scanner.OPA).is_file(), "Requires local OPA CLI")
class TestInstalledOpa(unittest.TestCase):
    def test_real_policy(self):
        for fields, status, decision in POLICY_CASES:
            with self.subTest(fields=fields):
                self.assertIs(scanner.opa_allows(fields), decision)
