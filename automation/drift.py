"""Compare two TF-001 reports, oldest first. Use paths in ~/security-evidence."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

if __package__:
    from .evidence import _evidence_directory
else:
    from evidence import _evidence_directory


REQUIRED = {f"NGX-{i:02}" for i in range(1, 13)}
TRANSITIONS = {
    ("PASS", "FAIL"): "REGRESSION",
    ("FAIL", "PASS"): "REMEDIATION",
    ("PASS", "UNKNOWN"): "EVIDENCE GAP",
    ("FAIL", "UNKNOWN"): "EVIDENCE GAP",
    ("UNKNOWN", "PASS"): "COMPLIANCE VERIFIED",
    ("UNKNOWN", "FAIL"): "FAILURE CONFIRMED",
}


def read_private(directory, name, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise PermissionError("Expected a private evidence file")
        content = stream.read(limit + 1)
        if len(content) > limit:
            raise ValueError("Oversized evidence")
        return content


def verified_bytes(path):
    """Hash the exact bytes that will be parsed. Never follow a checksum's path."""
    path = Path(path).expanduser().absolute()
    with _evidence_directory(path) as directory:
        checksum = read_private(directory, path.name + ".sha256", 512)
        raw = read_private(directory, path.name, 1024 * 1024)
    expected = f"{hashlib.sha256(raw).hexdigest()}  {path.name}\n"
    if checksum != expected.encode():
        raise ValueError("Checksum mismatch")
    return raw


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def validate_summary(summary, controls):
    counts = Counter(controls.values())
    total = len(controls)
    expected = {
        "total": total,
        "passed": counts["PASS"],
        "failed": counts["FAIL"],
        "unknown": counts["UNKNOWN"],
        "compliance_percentage": round(counts["PASS"] / total * 100, 2),
        "coverage_percentage": round((total - counts["UNKNOWN"]) / total * 100, 2),
    }
    if not isinstance(summary, dict):
        raise ValueError("Missing summary")
    for key, value in expected.items():
        actual = summary.get(key)
        types = (int,) if type(value) is int else (int, float)
        if type(actual) not in types or actual != value:
            raise ValueError("Inconsistent summary")


def parse_report(raw):
    report = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if (not isinstance(report, dict) or report.get("assessment_id") != "TF-001"
            or report.get("target") != "playground-nginx"):
        raise ValueError("Unexpected assessment or target")
    timestamp = report.get("timestamp")
    if not isinstance(timestamp, str) or datetime.fromisoformat(timestamp).tzinfo is None:
        raise ValueError("Expected timestamp with timezone")
    findings = report.get("findings")
    if not isinstance(findings, list) or not findings:
        raise ValueError("Expected a nonempty findings list")
    controls = {}
    for item in findings:
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str)
                for k in ("control_id", "status", "name", "remediation")):
            raise ValueError("Malformed finding")
        key, status = item["control_id"], item["status"]
        if not re.fullmatch(r"NGX-[0-9]{2}", key) or key in controls:
            raise ValueError("Invalid or duplicate control ID")
        if status not in ("PASS", "FAIL", "UNKNOWN"):
            raise ValueError("Invalid status")
        controls[key] = status
    validate_summary(report.get("summary"), controls)
    opa, gate = report.get("opa_decision"), report.get("gate")
    if opa not in ("ALLOW", "DENY") or gate not in ("ALLOW", "BLOCK"):
        raise ValueError("Invalid decision")
    if "NGX-05" in controls and (opa == "ALLOW") != (controls["NGX-05"] == "PASS"):
        raise ValueError("OPA disagreement")
    if gate == "ALLOW" and (opa != "ALLOW" or set(controls.values()) != {"PASS"}):
        raise ValueError("Inconsistent gate")
    return controls, report["summary"], gate


def compare(previous, current):
    """Caller supplies chronological order. Only IDs and statuses determine drift."""
    before, after = verified_bytes(previous), verified_bytes(current)
    old, prior, _ = parse_report(before)
    new, latest, gate = parse_report(after)
    changes = []
    for key in sorted(REQUIRED | old.keys() | new.keys()):
        left, right = old.get(key), new.get(key)
        if right is None:
            label = "MISSING"
        elif left is None:
            label = "ADDED"
        elif left == right:
            continue
        else:
            label = TRANSITIONS[left, right]
        changes.append(f"{key} | {left or 'ABSENT'} -> {right or 'ABSENT'} | {label}")

    for change in changes:
        print(change)
    if not changes:
        print("No control status changes")
    for name, field in (("Compliance", "compliance_percentage"), ("Coverage", "coverage_percentage")):
        print(f"{name}: {prior[field]:.2f}% -> {latest[field]:.2f}%")
    missing = (REQUIRED | old.keys()) - new.keys()
    allowed = not missing and gate == "ALLOW" and all(s == "PASS" for s in new.values())
    return 0 if allowed else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("current", type=Path)
    args = parser.parse_args(argv)
    try:
        code = compare(args.previous, args.current)
    except (OSError, ValueError, RecursionError, OverflowError):
        print("Invalid evidence. Check files, permissions, checksums and report fields. Gate BLOCK",
              file=sys.stderr)
        return 2
    print("Gate ALLOW" if code == 0 else "Gate BLOCK")
    return code


if __name__ == "__main__":
    sys.exit(main())
