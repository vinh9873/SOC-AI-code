package soc.action

import rego.v1

# ==============================================================================
# Adversarial OPA Safety Rail & Policy Boundary Challenge Tests
# ==============================================================================

# ------------------------------------------------------------------------------
# 1. Kill Switch Enforcement
# ------------------------------------------------------------------------------
test_kill_switch_hard_denies_block_ip if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.42",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": true},
	}
	result.result == "deny"
	"kill_switch_on" in result.reasons
}

test_kill_switch_missing_defaults_to_deny if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.42",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {},
	}
	result.result == "deny"
	"kill_switch_on" in result.reasons
}

# ------------------------------------------------------------------------------
# 2. Protected IP / Network Range Denial (RFC 1918, RFC 5735, Loopback, Cloud)
# ------------------------------------------------------------------------------
test_loopback_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "127.0.0.1",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_rfc1918_class_a_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "10.10.40.20",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_rfc1918_class_b_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "172.18.0.12",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_rfc1918_class_c_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "192.168.100.128",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_link_local_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "169.254.169.254",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_cgnat_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "100.64.0.1",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_multicast_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "224.0.0.1",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_broadcast_future_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "240.0.0.1",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_ipv6_loopback_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "::1",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_cloudflare_dns_in_never_touch_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "1.1.1.1",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_testnet2_in_never_touch_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "198.51.100.5",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

# ------------------------------------------------------------------------------
# 3. Target Malformation & Type Mismatch
# ------------------------------------------------------------------------------
test_cidr_slash_in_single_ip_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.8/32",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"invalid_target" in result.reasons
}

test_whitespace_in_target_ip_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": " 203.0.113.8 ",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"invalid_target" in result.reasons
}

test_tab_in_target_ip_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.8\t",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"invalid_target" in result.reasons
}

test_out_of_range_octet_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "256.1.1.1",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"invalid_target" in result.reasons
}

test_domain_as_target_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "evil.attacker.com",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"invalid_target" in result.reasons
}

test_missing_target_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "",
		"target_type": "ip",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"missing_target" in result.reasons
}

test_target_type_mismatch_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.42",
		"target_type": "host",
		"ttl_hours": 1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"target_type_mismatch" in result.reasons
}

# ------------------------------------------------------------------------------
# 4. TTL Boundary Conditions
# ------------------------------------------------------------------------------
test_negative_ttl_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.42",
		"target_type": "ip",
		"ttl_hours": -1,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"ttl_invalid" in result.reasons
}

test_zero_ttl_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.42",
		"target_type": "ip",
		"ttl_hours": 0,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"ttl_invalid" in result.reasons
}

test_excessive_ttl_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.42",
		"target_type": "ip",
		"ttl_hours": 25,
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"ttl_invalid" in result.reasons
}

test_string_ttl_is_denied if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.42",
		"target_type": "ip",
		"ttl_hours": "12",
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"ttl_invalid" in result.reasons
}

# ------------------------------------------------------------------------------
# 5. Protected Assets & Critical Infrastructure (Never-Touch)
# ------------------------------------------------------------------------------
test_dc01_host_isolation_is_denied if {
	result := decision with input as {
		"action": "isolate_host",
		"target": "dc01",
		"target_type": "host",
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_dc01_case_insensitive_host_isolation_is_denied if {
	result := decision with input as {
		"action": "isolate_host",
		"target": "DC01",
		"target_type": "host",
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_root_account_disable_is_denied if {
	result := decision with input as {
		"action": "disable_account",
		"target": "root",
		"target_type": "account",
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

test_administrator_case_insensitive_session_revoke_is_denied if {
	result := decision with input as {
		"action": "revoke_sessions",
		"target": "Administrator",
		"target_type": "account",
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"protected_target" in result.reasons
}

# ------------------------------------------------------------------------------
# 6. L3 Human-Only Actions
# ------------------------------------------------------------------------------
test_delete_data_is_never_allowed if {
	result := decision with input as {
		"action": "delete_data",
		"target": "security_logs",
		"target_type": "dataset",
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"l3_human_only" in result.reasons
}

test_shutdown_service_is_never_allowed if {
	result := decision with input as {
		"action": "shutdown_service",
		"target": "wazuh-manager",
		"target_type": "service",
		"runtime": {"kill_switch": false},
	}
	result.result == "deny"
	"l3_human_only" in result.reasons
}

# ------------------------------------------------------------------------------
# 7. Autoclose Safety Floor
# ------------------------------------------------------------------------------
test_autoclose_at_severity_floor_is_denied if {
	result := decision with input as {
		"action": "close_alert",
		"target": "alert-888",
		"target_type": "alert",
		"runtime": {"kill_switch": false},
		"alert": {"severity": 8},
	}
	result.result == "deny"
	"never_autoclose_high_severity" in result.reasons
}

# ------------------------------------------------------------------------------
# 8. Review Triggering (Approval Required)
# ------------------------------------------------------------------------------
test_excessive_blast_radius_triggers_approval_required if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.9",
		"target_type": "ip",
		"ttl_hours": 1,
		"risk_score": 80,
		"blast_radius": 2, # max is 1
		"runtime": {"kill_switch": false, "rate_limit_exceeded": false},
		"case": {"hold": false},
		"alert": {"injection_suspected": false},
		"asset": {"criticality": "standard"},
		"indicator": {"independent_signals": 2, "src_verified": true},
		"verdict": {"verdict": "true_positive", "confidence": 0.9, "downgraded": false},
	}
	result.result == "approval_required"
	"blast_radius_exceeded_or_unknown" in result.reasons
}

test_injection_suspected_triggers_approval_required if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.9",
		"target_type": "ip",
		"ttl_hours": 1,
		"risk_score": 80,
		"blast_radius": 1,
		"runtime": {"kill_switch": false, "rate_limit_exceeded": false},
		"case": {"hold": false},
		"alert": {"injection_suspected": true},
		"asset": {"criticality": "standard"},
		"indicator": {"independent_signals": 2, "src_verified": true},
		"verdict": {"verdict": "true_positive", "confidence": 0.9, "downgraded": false},
	}
	result.result == "approval_required"
	"injection_suspected_or_unknown" in result.reasons
}

test_downgraded_verdict_triggers_approval_required if {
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
		"verdict": {"verdict": "true_positive", "confidence": 0.9, "downgraded": true},
	}
	result.result == "approval_required"
	"verdict_does_not_support_auto" in result.reasons
}

test_insufficient_signals_triggers_approval_required if {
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
		"indicator": {"independent_signals": 1, "src_verified": true}, # min is 2
		"verdict": {"verdict": "true_positive", "confidence": 0.9, "downgraded": false},
	}
	result.result == "approval_required"
	"insufficient_independent_signals" in result.reasons
}

test_authorized_approver_resolves_review_to_allow if {
	result := decision with input as {
		"action": "block_ip",
		"target": "203.0.113.9",
		"target_type": "ip",
		"ttl_hours": 1,
		"blast_radius": 5, # High blast radius triggers review
		"runtime": {"kill_switch": false, "rate_limit_exceeded": false},
		"approval": {"approved_by": "nv.a@soclabs.local"},
	}
	result.result == "allow"
	result.reasons == ["approved_by_authorized_user"]
}
