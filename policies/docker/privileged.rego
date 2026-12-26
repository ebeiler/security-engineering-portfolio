package playground.docker

import rego.v1

# NGX-05 requires explicit evidence that privileged mode is disabled.
default allow := false

allow if {
	input.Privileged == false
}
