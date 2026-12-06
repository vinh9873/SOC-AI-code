package soc.action

import rego.v1

test_non_impacting_action_is_allowed if {
	result := decision with input as {"action": "enrich"}
	result.result == "allow"
	result.reasons == ["non_impacting_action"]
}

test_unknown_action_is_denied if {
	result := decision with input as {"action": "unknown"}
	result.result == "deny"
	"unknown_action" in result.reasons
}

test_protected_ip_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "8.8.8.8",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_high_severity_alert_cannot_be_autoclosed if {
	result := decision with input as {
		"action": "close_alert",
		"target": "alert-42",
		"target_type": "alert",
		"runtime": {"kill_switch": false},
		"alert": {"severity": 9},
	}
	result.result == "deny"
	"never_autoclose_high_severity" in result.reasons
}

test_l3_action_is_never_automatically_allowed if {
	result := decision with input as {
		"action": "reimage_host",
		"target": "workstation-7",
		"target_type": "host",
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"l3_human_only" in result.reasons
}

test_unlisted_approver_cannot_bypass_review if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.8",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false, "rate_limit_exceeded": false},
		"approval": {"approved_by": "unlisted-user"},
	}
	result.result == "approval_required"
}

test_qualified_low_blast_radius_block_can_auto_allow if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.9",
		"target_type": "ip",
		"ttl_hours": 1,
		"risk_score": 80,
		"blast_radius": 1,
		"runtime": {"kill_switch": false, "rate_limit_exceeded": false},
		"case": {"hold": false},
		"alert": {"injection_suspected": false},
		"asset": {"criticality": "standard"},
		"indicator": {"independent_signals": 2, "src_verified": true},
		"verdict": {"verdict": "true_positive", "confidence": 0.9, "downgraded": false},
	}
	result.result == "allow"
	result.reasons == ["auto_policy_satisfied"]
}

test_qualified_endpoint_malware_isolate_host_can_auto_allow if {
	result := decision with input as {
		"action": "isolate_host",
		"target": "webserver",
		"target_type": "host",
		"ttl_hours": 24,
		"risk_score": 52,
		"blast_radius": 1,
		"runtime": {"kill_switch": false, "rate_limit_exceeded": false},
		"case": {"hold": false},
		"alert": {"severity": 12, "injection_suspected": false},
		"asset": {"criticality": "standard"},
		"indicator": {"independent_signals": 1, "src_verified": false},
		"verdict": {"verdict": "true_positive", "confidence": 0.92, "downgraded": false},
	}
	result.result == "allow"
	result.reasons == ["auto_policy_satisfied"]
}

test_multi_host_isolate_requires_approval if {
	result := decision with input as {
		"action": "isolate_host",
		"target": "webserver",
		"target_type": "host",
		"ttl_hours": 24,
		"risk_score": 75,
		"blast_radius": 2,
		"runtime": {"kill_switch": false, "rate_limit_exceeded": false},
		"case": {"hold": false},
		"alert": {"severity": 12, "injection_suspected": false},
		"asset": {"criticality": "standard"},
		"indicator": {"independent_signals": 2, "src_verified": true},
		"verdict": {"verdict": "true_positive", "confidence": 0.95, "downgraded": false},
	}
	result.result == "approval_required"
	"blast_radius_exceeded_or_unknown" in result.reasons
}
