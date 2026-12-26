# TF-001 • NGX-05 before deployment

The question is whether the proposed containers would run with privileged mode disabled.
The separate Docker policy checks what is running. A plan can pass and the running
configuration can still drift.

## Read a synthetic plan

This excerpt represents the saved-plan JSON format produced by `terraform show -json`.

```json
{
  "format_version": "1.2",
  "resource_changes": [{
    "address": "docker_container.nginx",
    "mode": "managed",
    "type": "docker_container",
    "change": {
      "actions": ["create"],
      "after": {"privileged": false},
      "after_unknown": {"id": true}
    }
  }]
}
```

The proposed ID is unknown. That is fine because NGX-05 only needs the privilege
setting. The Boolean `false` in this example satisfies the requirement, so
`data.playground.terraform.allow` should return `true`. Changing the setting to
`true`, quoting it as `"false"`, omitting it, or marking it unknown should deny.
A denial can mean insufficient evidence. It does not prove privilege was enabled.

## Scope

- Require a version 1.x plan with exactly one managed `docker_container.nginx`.
  Reject plans marked incomplete or errored.
- Check every Docker container in `resource_changes`, including module resources,
  unchanged containers and both replacement orders. Other resource types are
  outside NGX-05. This policy assumes a trusted Terraform plan producer.
- Route deletion-only container changes to manual review because there is no
  proposed container to assess. This is a lab-specific decision.
- A caller must require an explicit allow decision and stop on evaluation errors.
  Unit tests alone do not enforce a deployment decision.

## Offline exercise

From the repository root, run these checks with OPA v1.

```sh
opa check --strict policies/terraform
opa test --fail-on-empty -v policies/terraform
```

The tests build synthetic inputs in memory. A passing denial test means the
policy refused the unsafe or ambiguous input as expected. No Docker daemon,
Terraform state or cloud credentials are needed. Keep real plan JSON out of
Git and logs because it can contain sensitive values.
