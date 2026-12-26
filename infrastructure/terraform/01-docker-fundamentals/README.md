# TF-001 · NGINX on rootless Docker

I used Terraform 1.17.3 and the Docker provider 4.7.0 to deploy a digest-pinned NGINX image on Linux AMD64. This lab assumes a Docker context named `rootless` and an available loopback port 8080.

## What I checked

| Question | Evidence |
| --- | --- |
| Can the local client reach NGINX? | HTTP HEAD returned 200. The listener was bound to 127.0.0.1:8080. |
| Which identity runs the server? | The NGINX master mapped from container UID 101 to an unprivileged host UID. |
| Were the privilege controls active? | The master had empty effective, permitted and bounding capability sets. NoNewPrivs was 1 and Seccomp was 2. |
| Did Docker inherit log rotation settings? | Inspection reported 10m and three files. Actual rollover remains untested. |
| Does a second plan converge? | Docker reported a combined memory and swap limit of 256 MiB. After I declared that value explicitly, the plan showed no changes. |

## Review before reuse

Verify the Docker endpoint and review the image digest, provider lock and port binding. Use a private working directory and protect state and saved plans. A new checkout lacks the original local state. Applying it against the original daemon could conflict with the existing container.

After hardening, the root filesystem rejected writes and a restricted 16 MiB tmpfs allowed temporary files. A process limit remains a follow-up item. See the [architecture notes](../../../ARCHITECTURE.md) for the validation boundaries.
