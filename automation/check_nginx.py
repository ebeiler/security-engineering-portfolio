"""Inspect Docker without modifying it and save private TF-001 evidence."""
from collections import Counter
from pathlib import Path
from typing import NamedTuple
import json
import os
import subprocess
import sys

if __package__:
    from . import evidence
else:
    import evidence

TARGET = "playground-nginx"
FIELDS = (
    "State.Running", "Config.User", "HostConfig.ReadonlyRootfs",
    "HostConfig.Privileged", "HostConfig.CapDrop", "HostConfig.CapAdd",
    "HostConfig.SecurityOpt", "HostConfig.Tmpfs", "HostConfig.Memory",
    "HostConfig.MemorySwap", "HostConfig.NanoCpus", "HostConfig.LogConfig",
    "HostConfig.PortBindings", "HostConfig.NetworkMode",
    "HostConfig.PublishAllPorts",
)
MIB = 1024 ** 2
OPA = os.environ.get("TF001_OPA_BIN", "/usr/local/bin/opa")
POLICY = Path(__file__).resolve().parents[1] / "policies/docker/privileged.rego"


def query(*args):
    result = subprocess.run(
        ["docker", "--context", "rootless", *args],
        capture_output=True, text=True, timeout=15, check=True,
    )
    return json.loads(result.stdout)


def collect():
    # Ask Docker for selected fields only. Never print raw inspect or stderr.
    options = query("info", "--format", "{{json .SecurityOptions}}")
    template = "{" + ",".join(
        json.dumps(path.split(".")[-1]) + ":{{json ." + path + "}}"
        for path in FIELDS
    ) + "}"
    data = query("container", "inspect", "--format", template, TARGET)
    if not isinstance(data, dict):
        raise ValueError("Invalid Docker response")
    if isinstance(options, list) and all(isinstance(x, str) for x in options):
        data["rootless"] = "name=rootless" in options
    return data


class Finding(NamedTuple):
    control: str
    name: str
    status: str
    action: str


def evaluate(data):
    """Evaluate each control independently without printing Docker values."""
    findings = []

    def check(control, name, fix, *requirements):
        failed = False
        missing = []
        for path, expected_type, matches in requirements:
            value = data
            for key in path.split("."):
                if not isinstance(value, dict) or key not in value:
                    missing.append(path)
                    break
                value = value[key]
            else:
                # Strict types prevent 0 from counting as an explicit False.
                if type(value) not in expected_type:
                    missing.append(path)
                elif not matches(value):
                    failed = True

        status = "FAIL" if failed else "UNKNOWN" if missing else "PASS"
        action = fix if failed else ""
        if missing:
            action += " Verify Docker evidence for " + ", ".join(missing) + " and rerun."
        findings.append(Finding(control, name, status, action.strip()))

    def equals(path, expected):
        return path, (type(expected),), lambda actual: actual == expected

    check("NGX-01", "Rootless daemon", "Select a verified rootless daemon.",
          equals("rootless", True))
    check("NGX-02", "Container running", "Review startup errors and restore service.",
          equals("Running", True))
    check("NGX-03", "Configured UID 101", "Use image UID 101 or set user to 101.",
          ("User", (str,), lambda user: user in ("101", "101:101")))
    check("NGX-04", "Read-only root", "Set read_only to true in Terraform.",
          equals("ReadonlyRootfs", True))
    check("NGX-05", "Privileged mode disabled", "Set privileged to false in Terraform.",
          equals("Privileged", False))
    check("NGX-06", "Capabilities", "Drop ALL capabilities and remove additions.",
          equals("CapDrop", ["ALL"]),
          ("CapAdd", (list, type(None)), lambda caps: caps in ([], None)))
    check("NGX-07", "No new privileges", "Set security_opts to no-new-privileges:true.",
          ("SecurityOpt", (list,), lambda opts: opts in (
              ["no-new-privileges:true"], ["no-new-privileges"])))

    flags = {"rw", "noexec", "nosuid", "nodev", "size=16m", "mode=1777"}
    check("NGX-08", "Restricted tmpfs",
          "Mount only /tmp as tmpfs with rw,noexec,nosuid,nodev,size=16m,mode=1777.",
          ("Tmpfs", (dict,), lambda mounts: set(mounts) == {"/tmp"}),
          ("Tmpfs./tmp", (str,), lambda value: set(value.split(",")) == flags))
    check("NGX-09", "Memory limits", "Set memory to 128 and memory_swap to 256 MiB.",
          equals("Memory", 128 * MIB), equals("MemorySwap", 256 * MIB))
    check("NGX-10", "CPU limit", "Set cpus to 0.5.",
          equals("NanoCpus", 500000000))
    check("NGX-11", "Log rotation", "Use json-file with max-size 10m and max-file 3.",
          equals("LogConfig.Type", "json-file"),
          equals("LogConfig.Config.max-size", "10m"),
          equals("LogConfig.Config.max-file", "3"))
    check("NGX-12", "Loopback publishing",
          "Use bridge mode and publish only TCP 8080 on 127.0.0.1.",
          equals("NetworkMode", "bridge"), equals("PublishAllPorts", False),
          equals("PortBindings", {
              "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]
          }))
    return findings


def opa_allows(data):
    """Submit only NGX-05 evidence. Preserve the distinction between absent and null."""
    if not Path(OPA).is_absolute():
        raise ValueError("TF001_OPA_BIN must be an absolute executable path")
    evidence = {"Privileged": data["Privileged"]} if "Privileged" in data else {}
    result = subprocess.run(
        [OPA, "eval", "--stdin-input", "--format", "json", "--data", str(POLICY),
         "data.playground.docker.allow"],
        input=json.dumps(evidence, allow_nan=False),
        capture_output=True, text=True, timeout=15, check=True,
    )
    response = json.loads(result.stdout)
    if not isinstance(response, dict) or "errors" in response:
        raise ValueError("Invalid OPA response")

    # A successful CLI exit alone cannot tell us whether the rule allowed access.
    rows = response.get("result")
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise ValueError("Expected one OPA result")
    expressions = rows[0].get("expressions")
    if not isinstance(expressions, list) or len(expressions) != 1:
        raise ValueError("Expected one OPA expression")
    expression = expressions[0]
    if not isinstance(expression, dict) or type(expression.get("value")) is not bool:
        raise ValueError("Expected a Boolean OPA decision")
    return expression["value"]


def report(findings, decision):
    counts = Counter(item.status for item in findings)
    total = len(findings)
    passed = counts["PASS"]
    assessed = passed + counts["FAIL"]
    print(f"TF-001 | {TARGET} | Docker configuration")
    for item in findings:
        print(f"[{item.status}] {item.control} {item.name}")
        if item.action:
            print(f"  {item.action}")
    print(f"PASS {passed} | FAIL {counts['FAIL']} | UNKNOWN {counts['UNKNOWN']}")
    print(f"Verified compliance {passed}/{total} ({passed / total:.2%})")
    print(f"Assessment coverage {assessed}/{total} ({assessed / total:.2%})")
    privileged = next(item for item in findings if item.control == "NGX-05")
    print("NGX-05 OPA", "ALLOW" if decision is True else "DENY")
    python_allows = privileged.status == "PASS"
    disagreement = decision is not python_allows
    code = 0 if passed == total and decision is True else 1
    if disagreement:
        code = 2

    try:
        record = evidence.build_evidence(findings, decision, code)
        path, digest = evidence.save_evidence(record)
        evidence.save_checksum(path, digest)
        if not evidence.verify_evidence(path, digest):
            raise ValueError("Evidence verification failed")
    except (OSError, ValueError, TypeError):
        print("ERROR — could not save or verify evidence. Gate BLOCK", file=sys.stderr)
        return 2

    print(f"Evidence: {path.name} and {path.name}.sha256")
    if disagreement:
        print("ERROR — NGX-05 disagreement between Python and OPA. Gate BLOCK",
              file=sys.stderr)
        return 2
    print("Gate ALLOW" if code == 0 else "Gate BLOCK")
    return code


def main():
    try:
        data = collect()
    except (OSError, subprocess.SubprocessError, ValueError):
        print("ERROR — check Docker, the rootless context and playground-nginx. "
              "No assessment completed. Gate BLOCK", file=sys.stderr)
        return 2
    findings = evaluate(data)
    try:
        decision = opa_allows(data)
    except (OSError, subprocess.SubprocessError, ValueError):
        print("ERROR — NGX-05 evaluation failed. Check OPA and privileged.rego. "
              "Gate BLOCK", file=sys.stderr)
        return 2
    return report(findings, decision)


if __name__ == "__main__":
    sys.exit(main())
