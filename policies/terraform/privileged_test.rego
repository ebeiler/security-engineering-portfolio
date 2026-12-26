package playground.terraform_test

import rego.v1
import data.playground.terraform.allow

container(actions, after, unknown) := {
	"address": "docker_container.nginx",
	"mode": "managed",
	"type": "docker_container",
	"change": {"actions": actions, "after": after, "after_unknown": unknown},
}

plan(changes) := {"format_version": "1.2", "resource_changes": changes}

safe := container(["create"], {"privileged": false}, {})

test_supported_actions if {
	every actions in [["create"], ["update"], ["no-op"], ["delete", "create"], ["create", "delete"]] {
		p := plan([container(actions, {"privileged": false}, {"id": true})])
		allow == true with input as p
	}
}

test_image_and_container if {
	image := {"address": "docker_image.nginx", "mode": "managed", "type": "docker_image", "change": {"actions": ["no-op"]}}
	p := plan([image, safe])
	allow == true with input as p
}

test_deny_unsafe_or_missing if {
	every after in [{"privileged": true}, {}, {"privileged": null}, {"privileged": 0}, {"privileged": "false"}, null] {
		p := plan([container(["update"], after, {})])
		allow == false with input as p
	}
}

test_deny_unknown if {
	every unknown in [{"privileged": true}, {"privileged": "false"}, null, true] {
		p := plan([container(["create"], {"privileged": false}, unknown)])
		allow == false with input as p
	}
}

test_deny_invalid_plan if {
	every p in [{}, plan([]), plan([safe, safe]), plan([safe, {}]), object.union(plan([safe]), {"complete": false}), object.union(plan([safe]), {"errored": true}), object.union(plan([safe]), {"format_version": "2.0"})] {
		allow == false with input as p
	}
}

test_deny_missing_target if {
	other := object.union(safe, {"address": "docker_container.other"})
	p := plan([other])
	allow == false with input as p
}

test_deny_delete_only if {
	p := plan([container(["delete"], null, {})])
	allow == false with input as p
}

test_deny_unsafe_second_container if {
	unsafe := container(["create"], {"privileged": true}, {})
	other := object.union(unsafe, {"address": "module.extra.docker_container.other"})
	p := plan([safe, other])
	allow == false with input as p
}
