# TF-001 Docker configuration checks

Run from the repository root on the Docker host as the user who owns the rootless daemon. Use Python 3.9+, the Docker CLI and OPA 1.23.3 at `/usr/local/bin/opa`. Keep the repository layout intact so the scanner can locate the policy. Before running, ensure the current user owns a real directory at `~/security-evidence` with mode `0700`. The scanner rejects a symbolic link or unsafe mode.

```sh
python3 -B automation/check_nginx.py
```

The script explicitly selects the rootless context. It reads Docker security options and selected container fields without changing the container or saving raw inspection output.

| Exit | Meaning |
|---|---|
| 0 | All 12 checks pass and OPA explicitly allows NGX-05, and report storage and verification succeed |
| 1 | At least one check failed or lacked required evidence |
| 2 | Collection, OPA evaluation or evidence handling failed, or the engines disagreed |

In CI, use the script as a required step and propagate its exit status. Only exit 0 allows deployment. The scanner itself never deploys, edits or restarts a container.

## Verify a report

After Docker collection and a Boolean OPA decision, the scanner writes a UTC-stamped JSON report and a matching `.json.sha256` file with mode `0600`. Each name is created exclusively. Blocked assessments also produce evidence. Collection and OPA evaluation errors stop before report creation.

On the Linux host, substitute the exact checksum filename printed by the scanner. Run from the evidence directory so the relative JSON filename resolves correctly.

```sh
cd ~/security-evidence && sha256sum --check -- TF-001_20261221T153045123456Z.json.sha256
```

Use the scanner exit code for enforcement. A storage error can leave an incomplete pair or a report showing a preliminary ALLOW even though the scanner returned 2. Treat those artifacts as incomplete and investigate before rerunning. A matching checksum detects changes relative to that checksum. Anyone able to replace both files can forge a matching pair.

## How Python checks the Rego decision

Python evaluates the 12 checks and sends only the `Privileged` field to the [local policy](../policies/docker/privileged.rego) over standard input. Missing evidence becomes `{}`. The scanner requires one JSON result containing one Boolean decision. A successful OPA process exit alone cannot authorize the gate.

| Python NGX-05 | OPA | Outcome |
|---|---|---|
| PASS | true | Continue checking the overall result |
| FAIL | false | Block with exit 1 |
| UNKNOWN | false | Block with exit 1 and preserve the evidence gap |
| Any disagreement or evaluation error | Any | Block with exit 2 |

The comparison adds no extra control to the score. A confirmed deny takes effect even if other controls pass. The scanner reports a gate decision only. It has no deployment permissions or actions in this workflow.

## Reading the report

Each control has a stable ID. For example, NGX-05 checks that privileged mode is explicitly disabled. Follow `HostConfig.Privileged` from `FIELDS` to `collect()`, then find `equals("Privileged", False)` in `evaluate()`.

- **PASS** means the observed values match the baseline.
- **FAIL** means at least one requirement is demonstrably violated. Review the suggested configuration change before applying it.
- **UNKNOWN** means the available evidence cannot establish a verdict. Check the named field, Docker version and context, then rerun.

A definite violation takes precedence over missing evidence in the same control. The report includes both actions. An explicit null for `CapAdd` represents no added capabilities in this lab. An absent key leaves the additions unknown.

### Example using simulated evidence

```text
[FAIL] NGX-04 Read-only root
  Set read_only to true in Terraform.
[UNKNOWN] NGX-05 Privileged mode disabled
  Verify Docker evidence for Privileged and rerun.
PASS 10 | FAIL 1 | UNKNOWN 1
Verified compliance 10/12 (83.33%)
Assessment coverage 11/12 (91.67%)
Gate BLOCK
```

Both metrics use all 12 controls as the denominator. Verified compliance counts passes. Coverage counts passes plus confirmed failures. A collection error exits with code 2 without presenting misleading percentages.

## Scope

The earlier Python-only live assessment passed all 12 controls. That gives 100% verified compliance and 100% assessment coverage for this container baseline at the time of the scan. The example above uses simulated evidence.

| ID | Evidence | Required result |
|---|---|---|
| NGX-01 | Daemon security options | Rootless marker present |
| NGX-02 | Running state | True |
| NGX-03 | Configured user | UID 101, optionally with GID 101 |
| NGX-04 | Root filesystem | Read-only |
| NGX-05 | Privileged mode | Explicitly false |
| NGX-06 | Linux capabilities | Drop ALL and add none |
| NGX-07 | Security options | No new privileges |
| NGX-08 | Temporary filesystem | Only `/tmp` in the tmpfs map, 16 MiB, mode 1777, rw, noexec, nosuid, nodev |
| NGX-09 | Memory limits | 128 MiB RAM and 256 MiB combined RAM and swap |
| NGX-10 | CPU quota | 0.5 CPU |
| NGX-11 | Log driver and rotation | json-file, 10m per file, three files |
| NGX-12 | Network mode and port bindings | Bridge, automatic publishing disabled, only TCP 8080 on IPv4 loopback |

These rules compare the specific TF-001 configuration. Equivalent options in other formats may fail exact comparisons. A clean result does not prove that writes are blocked, HTTP works, or the process is running under the expected host UID. Keep the separate [runtime tests](../README.md) and Terraform drift review.

## Practice without modifying a live container

```sh
python3 -B -m unittest discover -s automation -v
```

The tests simulate Docker locally. When OPA is installed, an additional test runs the real policy with six synthetic inputs. A skip means that integration test still needs to run on an OPA host. See `test_executive_example` for the report above. Compare it with `test_unknown_alone_blocks` and `test_failure_alone_blocks` to see why the same gate decision can require different follow-up work.

## Gate regression tests

Run the [23 scenarios](test_gate_regression.py) from the repository root with Python 3.9 or later.

```sh
python3 -B -m unittest discover -s automation -p test_gate_regression.py -v
```

The tests run the real scanner entry point with simulated Docker and OPA subprocesses. Each checks the exit code, exactly one gate decision, the reason, and the evidence sent to OPA. A synthetic marker checks for accidental disclosure in output. No Docker daemon or OPA installation is required for this file.

| Scenario group | Count | Expected gate | Scanner exit |
|---|---:|---|---:|
| Compliant baseline | 1 | ALLOW | 0 |
| Privileged mode, missing field, string in place of Boolean, excess memory | 4 | BLOCK | 1 |
| Python FAIL or UNKNOWN with OPA allow, Python PASS with OPA deny | 3 | BLOCK | 2 |
| Missing executable, timeout, nonzero OPA exit | 3 | BLOCK | 2 |
| Invalid JSON, undefined decision, string, number, null, empty or multiple results, errors alongside allow | 8 | BLOCK | 2 |
| Saved report for a read-only root violation | 1 | BLOCK | 1 |
| Unsafe directory, checksum write failure or digest mismatch | 3 | BLOCK | 2 |

All 23 scenarios passed locally. A passing negative test means the scanner blocked for the expected reason. The test process itself exits successfully when all assertions hold. These checks demonstrate scanner behavior. A pipeline still needs to enforce the scanner exit code.

## Compare two assessments

Run from the repository root. Replace the example filenames with two reports in your private evidence directory. Supply the older one first. The command trusts argument order and does not check freshness.

```sh
python3 -B automation/drift.py \
  ~/security-evidence/previous.json \
  ~/security-evidence/current.json
echo "Drift exit code: $?"
```

Each report needs its matching `.json.sha256` file. Keep the original filenames because the checksum records include them. The tool expects an owner-only directory (0700) and regular files (0600) owned by the running user. It rejects symbolic links at those entries. Lab limits are 1 MiB per report and 512 bytes per checksum record.

| Exit | Interpretation |
|---|---|
| 0 | All required and previous controls are present, all current findings pass and the current report permits progression. |
| 1 | A control is missing, failed or unknown, or the current report blocks. |
| 2 | The comparison cannot be trusted. Check access, hashes, JSON structure, control IDs, totals and OPA agreement. |

A change from FAIL to PASS is a remediation. A change from UNKNOWN to PASS establishes compliance without proving a fix occurred. The tool distinguishes newly confirmed failures from regressions and flags added or missing controls. Percentages use each report's own denominator. A missing control can therefore block even when the summary reads 100%.

Keep the original scanner exit status as a separate prerequisite. These files cannot establish provenance if someone replaces both a report and its checksum.
