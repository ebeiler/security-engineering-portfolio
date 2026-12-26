package playground.terraform

import rego.v1

default allow := false

allow if {
	is_object(input)
	regex.match("^1[.][0-9]+$", input.format_version)
	object.get(input, "errored", false) == false
	object.get(input, "complete", true) == true

	changes := input.resource_changes
	is_array(changes)
	targets := [rc | some rc in changes; rc.address == "docker_container.nginx"]
	count(targets) == 1
	targets[0].type == "docker_container"
	targets[0].mode == "managed"

	every rc in changes {
		is_string(rc.address)
		is_string(rc.type)
		rc.mode in {"managed", "data"}
		acceptable(rc)
	}
}

acceptable(rc) if {
	rc.type != "docker_container"
}

acceptable(rc) if {
	rc.type == "docker_container"
	rc.mode == "managed"
	rc.change.actions in {
		["create"],
		["update"],
		["no-op"],
		["create", "delete"],
		["delete", "create"],
	}
	is_object(rc.change.after)
	rc.change.after.privileged == false

	# A known value may have no corresponding entry in after_unknown.
	unknown := object.get(rc.change, "after_unknown", {})
	is_object(unknown)
	object.get(unknown, "privileged", false) == false
}
