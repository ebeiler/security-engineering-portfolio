package playground.docker_test

import rego.v1
import data.playground.docker.allow

test_allow_disabled if {
	allow == true with input as {"Privileged": false}
}

test_deny_enabled if {
	allow == false with input as {"Privileged": true}
}

test_deny_missing if {
	allow == false with input as {}
}

test_deny_null if {
	allow == false with input as {"Privileged": null}
}

test_deny_string if {
	allow == false with input as {"Privileged": "false"}
}

test_deny_zero if {
	allow == false with input as {"Privileged": 0}
}
