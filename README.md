# TF-001 · Testing container security from Terraform to runtime

I built this lab to answer a practical question. If a container passes a Terraform review, how can I verify that Docker is running it with the intended restrictions?

I provisioned an unprivileged NGINX container with Terraform, wrote a Python scanner for 12 Docker controls and used Open Policy Agent (OPA) to check privileged mode at two points. One Rego policy evaluates a proposed Terraform configuration. A second evaluates evidence from the running container.

![Three trust boundaries showing pull request validation, local deployment and private evidence collection](docs/tf-001-architecture.svg)

[Architecture and threat model](ARCHITECTURE.md) · [Terraform](infrastructure/terraform/01-docker-fundamentals/) · [Plan policy](policies/terraform/) · [Runtime policy](policies/docker/) · [Scanner and drift checks](automation/) · [CI workflow](.github/workflows/security-validation.yml)

## The regression that changed my gate

I changed the proposed privilege setting in memory. OPA returned `false`, yet the command exited successfully. A pipeline relying on that exit code would have continued. I tested both queries with `opa eval --fail` and the same simulated violation.

| Query | Result | Exit |
|---|---|---|
| `data.playground.terraform.allow == true` | Defined Boolean false | 0 |
| `data.playground.terraform.allow = true` | No match | 1 |

The second query requires an explicit match to true. The original compliant plan exited 0. CI now checks both outcomes on synthetic inputs and fails if either differs. Evaluating a real saved plan remains a separate operator step.

## Results from the original lab

| Question | Observed result |
|---|---|
| Did the service work after hardening? | HTTP 200 on loopback. Writes to the NGINX configuration directory failed and temporary file creation succeeded. |
| Did the runtime match the baseline? | 12 passed, 0 failed and 0 unknown at assessment time. Python and OPA agreed on privileged mode. |
| What did CI exercise? | Terraform formatting and validation, 6 Docker and 8 Terraform Rego rules, two exit-code scenarios and 62 Python tests. |
| Did the controls change between scans? | Two reports had different timestamps and matching control statuses. The comparison verifies each checksum before matching findings by control ID. |

These results cover one lab configuration. CI does not deploy the container or access the lab host. The live reports, Terraform state and saved plans stay private.

## Run the tests without deploying infrastructure

Use Python 3.9+ and OPA v1. The original lab used OPA 1.23.3. Run from the repository root.

```bash
opa check --strict policies/docker policies/terraform
opa test --fail-on-empty -v policies/docker policies/terraform
TF001_OPA_BIN="$(command -v opa)" python3 -B -m unittest discover -s automation
```

Check the test summary for skips. The installed OPA integration test requires an accessible executable. For live assessment prerequisites and interpretation of exit codes, see the [scanner guide](automation/README.md).
