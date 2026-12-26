# Architecture

## TF-001 · From pull request to runtime evidence

![A developer pushes to GitHub. Actions validates the change. An operator separately provisions rootless Docker on the lab host. The scanner evaluates NGINX and stores reports for comparison.](docs/tf-001-architecture.svg)

[Open the full-size diagram](docs/tf-001-architecture.svg)

The three shaded areas identify where code runs and which identity controls it. Solid arrows show code, control or evidence flow. The dashed arrow marks a manual transfer of reviewed code. The hosted runner has no deployment step or connection to the lab Docker socket.

| Boundary | Access and controls | Remaining exposure |
|---|---|---|
| Workstation to repository | The developer authenticates to GitHub and pushes a feature branch. Pull requests targeting main trigger validation. | Reviewers need to match validation results to the latest revision. |
| Repository to hosted runner | The [workflow](.github/workflows/security-validation.yml) grants read access to repository contents. Checkout uses a pinned commit and does not persist credentials. Terraform and OPA downloads use pinned SHA-256 digests. | Changes to workflow code, dependencies and trusted digests require review. |
| Repository to lab host | An operator fetches reviewed code using SSH and runs Terraform locally. The provider selects the rootless context. | The local account controls the user daemon and has access to local Terraform state. |
| Runtime to evidence storage | The scanner reads selected Docker fields. It writes reports and checksums with mode 0600 under a 0700 directory outside Git. | A compromised owner can replace both files. Retain an independent integrity record for stronger assurance. |

### What the pipeline verifies

Manual runs and pull requests use the same job. Terraform checks formatting, initializes with the backend disabled and the provider lock file read-only, then validates configuration. The job checks Rego in strict mode, requires six Docker and eight Terraform policy tests, checks the allow and deny exit codes on synthetic plans and runs the Python suite with synthetic Docker inputs. It rejects skipped tests and requires the installed OPA integration test. It does not run a Terraform plan, apply infrastructure or inspect live NGINX.

## Remote threat model

The assets are the reviewed revision, operator session, Terraform plan and state, user Docker socket, and assessment records. Assume a remote actor can submit misleading content, compromise a dependency or take over an authenticated session. Physical access and the legacy Compose stacks are outside TF-001.

| Attack path | Control observed in TF-001 | Residual risk and next check |
|---|---|---|
| Stolen session → local changes or daemon commands | SSH authenticates the repository connection. The lab account uses its own Docker socket. | A session can reuse existing authority. Test session revocation and recovery. |
| Untrusted instructions → agent runs an unintended command | The lab working agreements require operator approval for changes. | A procedure depends on human review. Test restricted execution and audit records. |
| Modified workflow or test → misleading green result | PR validation requires named Rego tests, checks exit codes and rejects skipped Python tests. | A change could weaken its own checks. Review workflow and policy changes independently. |
| Substituted dependency → code runs on the runner or host | Checkout uses a commit pin, the provider has a lock file and NGINX uses an image digest. | A malicious revision could change the expected digest too. Verify provenance during upgrades. |
| Different plan applied after review → privileged workload | The local plan check rejected a simulated privileged container. The scanner checks the running configuration separately. | Bind approval to the exact plan used for deployment. |
| Compromised NGINX → writes or excessive privileges | UID 101, dropped capabilities, no new privileges, a read-only root and restricted temporary storage limit the process. | Local clients can reach the service. Test resource limits and review mounts after changes. |
| Exposed plan or report → disclosure or forged evidence | Private file modes, Git exclusions, selected fields and report checksums reduce exposure. | The same account can rewrite both records. Test redaction and independent retention. |

### Three decisions for one control

1. **Pull request.** CI checks that the policy treats a simulated privilege change correctly. A successful denial test means the test passed.
2. **Before deployment.** On the lab host, the operator streamed a saved plan into the [Terraform policy](policies/terraform/README.md). The original plan passed. Changing only the proposed privilege field in memory produced exit 1. This exercise did not run an apply.
3. **After deployment.** The [runtime rule](policies/docker/privileged.rego) evaluates Docker evidence. Even when it allows NGX-05, another control can block the scanner.

## Docker access on the lab host

```text
Administrative client → system socket   → system daemon   → system storage
Lab Docker CLI        → user socket     → rootless daemon → user storage
Terraform provider    → user socket     → rootless daemon → NGINX
Python scanner        → Docker CLI      → user socket     → selected evidence
```

Both daemons are active. The rootless context gives the lab account access to its own daemon while the system socket remains restricted. Each daemon needs its own logging configuration. The system daemon reported AppArmor. The rootless daemon reported built-in seccomp and cgroup namespaces alongside rootless mode. The user service has CPU, memory and process controllers available. Docker reported the configured CPU and memory limits. Enforcement under load remains untested.

## Historical comparison

The [drift command](automation/drift.py) reads two report and checksum pairs from private storage. It hashes the same bytes it parses, verifies the target and summary, then compares statuses by control ID. The required set includes NGX-01 through NGX-12 even if both reports omit a control. A control present only in the earlier report also blocks pending review.

The caller chooses the order and baseline. The command makes no Docker requests. Its verdict describes the supplied evidence and cannot establish the current state of a running container.

## Deployment and evidence flow

The development checkout publishes reviewed changes to GitHub. The lab checkout fetches and fast-forwards to a reviewed commit. Terraform state, saved plans and backups stay outside version control. The scanner runs on the Docker host and requests selected fields through the rootless context.

The [scanner](automation/README.md) checks 12 controls in Python and sends only privileged-mode evidence to the local OPA CLI for a second decision on NGX-05. Disagreement blocks with exit 2. An OPA allow is scoped to one control, so a failure elsewhere still blocks the overall gate. Separating collection from evaluation lets tests inject a failing configuration while the live service stays hardened. Exit code 0 allows progression, 1 blocks on a failure or unknown, and 2 identifies an assessment error. The operator runs this live assessment separately from CI.

After policy evaluation, the scanner writes selected findings, summary metrics and the assessment decision to a private host directory. It saves a separate SHA-256 record and rechecks the report against the original digest before printing ALLOW. Storage or verification errors return 2. Both files share one trust boundary. Independent retention remains planned.
