# NGX-05 · Privileged mode disabled

The [policy](privileged.rego) answers one question. Does the supplied evidence explicitly show that Docker privileged mode is disabled? A positive answer covers only NGX-05. The [Python scanner](../../automation/check_nginx.py) evaluates all 12 controls and cross-checks NGX-05 against this policy.

## Evidence and decisions

Use the top-level `Privileged` key produced by the scanner's collector. Raw Docker inspection nests this field under `HostConfig`. The policy expects the normalized object, without a surrounding array.

| Synthetic input | Expected `allow` | Python finding |
|---|---|---|
| `{"Privileged": false}` | true | PASS |
| `{"Privileged": true}` | false | FAIL |
| `{}` | false | UNKNOWN |
| `{"Privileged": null}` | false | UNKNOWN |
| `{"Privileged": "false"}` | false | UNKNOWN |
| `{"Privileged": 0}` | false | UNKNOWN |

When the field is missing, the comparison is undefined. The default rule supplies an explicit false decision. The Boolean decision alone cannot distinguish a violation from missing evidence. Keep that distinction in compliance reports.

## Validate from the repository root

With OPA 1.23.3, check the modules for compilation errors and run the [six synthetic tests](privileged_test.rego). These commands read local files and require no Docker connection.

```sh
opa check --strict policies/docker
opa test --fail-on-empty -v policies/docker
```

Each test substitutes an input using `with input as`. The denial tests require an explicit false result so they catch an accidentally removed default. Expect six passing tests.

## Try a single decision

Pipe a sample object into OPA and query the rule at its package path. Change the input to `{}` to see the default decision.

```sh
printf '%s\n' '{"Privileged":false}' | opa eval --stdin-input --format pretty --data policies/docker/privileged.rego 'data.playground.docker.allow'
```

The expected output is `true`. A successful evaluation can also return `false`. A future deployment gate must require an explicit true decision and block on evaluation errors. No pipeline or Docker configuration is changed by this exercise.
