"""Build TF-001 evidence from a completed assessment."""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat


def build_evidence(findings, decision, exit_code):
    """Return a report using the scanner's findings, OPA decision and gate exit code."""
    counts = Counter(item.status for item in findings)

    total = len(findings)
    passed = counts["PASS"]
    failed = counts["FAIL"]
    unknown = counts["UNKNOWN"]
    assessed = passed + failed

    if total == 0:
        raise ValueError("Cannot generate an empty assessment")

    report = {
        "assessment_id": "TF-001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": "playground-nginx",
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "unknown": unknown,
            "compliance_percentage": round(passed / total * 100, 2),
            "coverage_percentage": round(assessed / total * 100, 2),
        },
        "opa_decision": "ALLOW" if decision is True else "DENY",
        "gate": "ALLOW" if exit_code == 0 else "BLOCK",
        "findings": [
            {
                "control_id": item.control,
                "name": item.name,
                "status": item.status,
                "remediation": item.action,
            }
            for item in findings
        ],
    }

    return report


def save_evidence(report):
    """Save a new private JSON report and return its path and SHA-256 digest."""
    directory = Path.home() / "security-evidence"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    filename = f"TF-001_{timestamp}.json"
    content = json.dumps(report, indent=4, allow_nan=False).encode("utf-8")
    checksum = hashlib.sha256(content).hexdigest()

    filepath = directory / filename
    with _evidence_directory(filepath) as directory_fd:
        _write_private(directory_fd, filename, content)
    return filepath, checksum


@contextmanager
def _evidence_directory(filepath):
    directory = Path.home() / "security-evidence"
    if filepath.parent != directory or not re.fullmatch(r"[A-Za-z0-9_-]+\.json", filepath.name):
        raise ValueError("Expected a JSON report inside the evidence directory")

    # Validate and access files through the same directory handle, even if renamed.
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("Evidence directory must belong to the current user and have mode 700")

        yield directory_fd
    finally:
        os.close(directory_fd)


def _write_private(directory_fd, filename, content):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(filename, flags, 0o600, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(content)


def _report_digest(directory_fd, filename):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(filename, flags, dir_fd=directory_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise PermissionError("Expected a regular report owned by the current user")
        digest = hashlib.sha256()
        while chunk := os.read(fd, 65536):
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def save_checksum(filepath, checksum):
    """Create a private sha256sum record only if the report still matches."""
    filepath = Path(filepath)
    checksum_path = filepath.with_suffix(".json.sha256")
    with _evidence_directory(filepath) as directory_fd:
        if _report_digest(directory_fd, filepath.name) != checksum:
            raise ValueError("Report does not match the supplied SHA-256 digest")
        content = f"{checksum}  {filepath.name}\n".encode("utf-8")
        _write_private(directory_fd, checksum_path.name, content)
    return checksum_path


def verify_evidence(filepath, expected_checksum):
    """Return False for a mismatch and raise on inaccessible evidence."""
    filepath = Path(filepath)
    with _evidence_directory(filepath) as directory_fd:
        return _report_digest(directory_fd, filepath.name) == expected_checksum
