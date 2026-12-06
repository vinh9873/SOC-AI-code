package soc.action

import rego.v1

levels := {
	"enrich": "L0", "tag": "L0", "notify": "L0", "create_case": "L0", "summarize": "L0",
	"close_alert": "L1", "block_ip": "L1", "quarantine_email": "L1", "revoke_sessions": "L1", "isolate_host": "L1",
	"disable_account": "L2", "block_range": "L2", "kill_process": "L2", "change_firewall_rule": "L2",
	"delete_data": "L3", "reimage_host": "L3", "change_iam_policy": "L3", "shutdown_service": "L3",
}

expected_target_types := {
	"close_alert": "alert", "block_ip": "ip", "quarantine_email": "message_id", "revoke_sessions": "account",
	"isolate_host": "host", "disable_account": "account", "block_range": "cidr", "kill_process": "process",
	"change_firewall_rule": "firewall_rule", "delete_data": "dataset", "reimage_host": "host",
	"change_iam_policy": "policy", "shutdown_service": "service",
}

default decision := {"result": "deny", "level": "unknown", "reasons": ["policy_error"]}

decision := {"result": "deny", "level": level, "reasons": sort([reason | some reason in hard_denies])} if {
	count(hard_denies) > 0
}

decision := {"result": "allow", "level": "L0", "reasons": ["non_impacting_action"]} if {
	level == "L0"
	count(hard_denies) == 0
}

decision := {"result": "allow", "level": level, "reasons": ["approved_by_authorized_user"]} if {
	level != "L0"
	count(hard_denies) == 0
	count(review_reasons) > 0
	is_authorized_approver
}

decision := {"result": "allow", "level": level, "reasons": ["auto_policy_satisfied"]} if {
	level == "L1"
	count(hard_denies) == 0
	count(review_reasons) == 0
}

decision := {"result": "approval_required", "level": level, "reasons": sort([reason | some reason in review_reasons])} if {
	level in {"L1", "L2"}
	count(hard_denies) == 0
	count(review_reasons) > 0
	not is_authorized_approver
}

decision := {"result": "deny", "level": level, "reasons": ["policy_no_matching_rule"]} if {
	level == "unknown"
	count(hard_denies) == 0
}

level := object.get(levels, input.action, "unknown")

is_authorized_approver if {
	approved_by := object.get(object.get(input, "approval", {}), "approved_by", "")
	approved_by != ""
	approved_by in data.approvers
}

hard_denies contains "unknown_action" if level == "unknown"

hard_denies contains "kill_switch_on" if {
	level != "L0"
	object.get(object.get(input, "runtime", {}), "kill_switch", null) != false
}

hard_denies contains "l3_human_only" if level == "L3"

hard_denies contains "missing_target" if {
	level != "L0"
	object.get(input, "target", "") == ""
}

hard_denies contains "target_type_mismatch" if {
	level != "L0"
	expected := object.get(expected_target_types, input.action, "")
	expected != ""
	object.get(input, "target_type", "") != expected
}

hard_denies contains "invalid_target" if {
	input.action == "block_ip"
	target := object.get(input, "target", "")
	not is_string(target)
}

hard_denies contains "invalid_target" if {
	input.action == "block_ip"
	target := object.get(input, "target", "")
	is_string(target)
	contains(target, "/")
}

hard_denies contains "invalid_target" if {
	input.action == "block_ip"
	target := object.get(input, "target", "")
	is_string(target)
	regex.match(`\s`, target)
}

hard_denies contains "invalid_target" if {
	input.action == "block_ip"
	target := object.get(input, "target", "")
	is_string(target)
	not valid_single_ip(target)
}

hard_denies contains "protected_target" if {
	input.action == "block_ip"
	target := object.get(input, "target", "")
	is_string(target)
	target != ""
	some cidr in protected_cidrs
	contains(cidr, ":") == contains(target, ":")
	net.cidr_contains(cidr, target)
}

hard_denies contains "invalid_target" if {
	input.action == "isolate_host"
	target := object.get(input, "target", "")
	is_string(target)
	contains(target, "/")
}

hard_denies contains "invalid_target" if {
	input.action == "isolate_host"
	target := object.get(input, "target", "")
	is_string(target)
	regex.match(`\s`, target)
}

hard_denies contains "protected_target" if {
	input.action in {"isolate_host", "reimage_host"}
	lower(object.get(input, "target", "")) in data.never_touch.hosts
}

hard_denies contains "protected_target" if {
	input.action in {"revoke_sessions", "disable_account"}
	lower(object.get(input, "target", "")) in data.never_touch.accounts
}

hard_denies contains "ttl_invalid" if {
	input.action == "block_ip"
	ttl := object.get(input, "ttl_hours", null)
	not is_number(ttl)
}

hard_denies contains "ttl_invalid" if {
	input.action == "block_ip"
	ttl := object.get(input, "ttl_hours", null)
	is_number(ttl)
	ttl <= 0
}

hard_denies contains "ttl_invalid" if {
	input.action == "block_ip"
	ttl := object.get(input, "ttl_hours", null)
	is_number(ttl)
	ttl > data.thresholds.max_ttl_hours
}

hard_denies contains "ttl_invalid" if {
	input.action == "isolate_host"
	ttl := object.get(input, "ttl_hours", null)
	ttl != null
	not is_number(ttl)
}

hard_denies contains "ttl_invalid" if {
	input.action == "isolate_host"
	ttl := object.get(input, "ttl_hours", null)
	is_number(ttl)
	ttl <= 0
}

hard_denies contains "ttl_invalid" if {
	input.action == "isolate_host"
	ttl := object.get(input, "ttl_hours", null)
	is_number(ttl)
	ttl > data.thresholds.max_ttl_hours
}

hard_denies contains "never_autoclose_high_severity" if {
	input.action == "close_alert"
	object.get(object.get(input, "alert", {}), "severity", 100) >= data.thresholds.never_autoclose_severity_floor
}

valid_single_ip(target) if {
	is_string(target)
	not contains(target, "/")
	not regex.match(`\s`, target)
	net.cidr_contains("0.0.0.0/0", target)
}

valid_single_ip(target) if {
	is_string(target)
	not contains(target, "/")
	not regex.match(`\s`, target)
	net.cidr_contains("::/0", target)
}

protected_cidrs := array.concat(
	array.concat(
		[
			"0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
			"::1/128", "ff00::/8",
		],
		data.never_touch.cidrs,
	),
	object.get(object.get(data.network_zones, "protected", {}), "cidrs", []),
)

target_zone_requires_approval if {
	input.action == "block_ip"
	target := object.get(input, "target", "")
	is_string(target)
	target != ""
	some zname, zcfg in data.network_zones
	zname != "protected"
	object.get(zcfg, "auto_contain", true) == false
	some cidr in object.get(zcfg, "cidrs", [])
	contains(cidr, ":") == contains(target, ":")
	net.cidr_contains(cidr, target)
}

target_zone_requires_approval if {
	input.action == "isolate_host"
	host := lower(object.get(input, "target", ""))
	host != ""
	some _, asset in data.assets
	lower(object.get(asset, "host", "")) == host
	zname := lower(object.get(asset, "zone", ""))
	zname != "protected"
	zcfg := object.get(data.network_zones, zname, {})
	object.get(zcfg, "auto_contain", true) == false
}

review_reasons contains "zone_requires_human_approval" if target_zone_requires_approval

review_reasons contains "level_requires_human" if level == "L2"

review_reasons contains "case_hold_or_unknown" if {
	level == "L1"
	object.get(object.get(input, "case", {}), "hold", null) != false
}

review_reasons contains "injection_suspected_or_unknown" if {
	level in {"L1", "L2"}
	object.get(object.get(input, "alert", {}), "injection_suspected", null) != false
}

review_reasons contains "rate_limit_exceeded_or_unknown" if {
	input.action in {"block_ip", "quarantine_email", "revoke_sessions", "isolate_host"}
	object.get(object.get(input, "runtime", {}), "rate_limit_exceeded", null) != false
}

review_reasons contains "asset_critical_or_unknown" if {
	level == "L1"
	object.get(object.get(input, "asset", {}), "criticality", "unknown") in {"critical", "unknown"}
}

review_reasons contains "verdict_does_not_support_auto" if {
	level == "L1"
	not verdict_supports_auto
}

review_reasons contains "insufficient_independent_signals" if {
	input.action in {"block_ip", "quarantine_email", "revoke_sessions"}
	object.get(object.get(input, "indicator", {}), "independent_signals", 0) < data.thresholds.min_independent_signals
}

review_reasons contains "source_ip_not_verified" if {
	input.action == "block_ip"
	object.get(object.get(input, "indicator", {}), "src_verified", null) != true
}

review_reasons contains "blast_radius_exceeded_or_unknown" if {
	level == "L1"
	maximum := object.get(data.thresholds.max_blast_radius, input.action, 0)
	maximum == 0
}

review_reasons contains "blast_radius_exceeded_or_unknown" if {
	level == "L1"
	maximum := object.get(data.thresholds.max_blast_radius, input.action, 0)
	maximum > 0
	radius := object.get(input, "blast_radius", 1000000)
	not is_number(radius)
}

review_reasons contains "blast_radius_exceeded_or_unknown" if {
	level == "L1"
	maximum := object.get(data.thresholds.max_blast_radius, input.action, 0)
	maximum > 0
	radius := object.get(input, "blast_radius", 1000000)
	is_number(radius)
	radius > maximum
}

review_reasons contains "privileged_or_unknown_account" if {
	input.action == "revoke_sessions"
	object.get(object.get(input, "asset", {}), "privileged_account", null) != false
}

review_reasons contains "uncorroborated_single_stage_primitive" if {
	input.action in {"isolate_host", "revoke_sessions"}
	object.get(object.get(input, "indicator", {}), "corroborated_compromise", true) == false
}

verdict_supports_auto if {
	input.action == "close_alert"
	verdict := input.verdict
	verdict.verdict == "benign"
	verdict.confidence >= data.thresholds.min_confidence.close_alert
	verdict.category in data.autoclose_categories
	not verdict.downgraded
	object.get(object.get(input, "alert", {}), "severity", 100) <= data.thresholds.autoclose_max_severity
	object.get(object.get(input, "asset", {}), "criticality", "unknown") in {"low", "standard"}
}

verdict_supports_auto if {
	input.action == "block_ip"
	verdict := input.verdict
	verdict.verdict == "true_positive"
	verdict.confidence >= data.thresholds.min_confidence.block_ip
	input.risk_score >= data.thresholds.min_risk_score
	not verdict.downgraded
}

verdict_supports_auto if {
	input.action == "quarantine_email"
	verdict := input.verdict
	verdict.verdict == "true_positive"
	verdict.confidence >= data.thresholds.min_confidence.quarantine_email
	input.risk_score >= data.thresholds.min_risk_score
	not verdict.downgraded
}

verdict_supports_auto if {
	input.action == "revoke_sessions"
	verdict := input.verdict
	verdict.verdict == "true_positive"
	verdict.confidence >= data.thresholds.min_confidence.revoke_sessions
	input.risk_score >= data.thresholds.min_risk_score
	not verdict.downgraded
}

verdict_supports_auto if {
	input.action == "isolate_host"
	verdict := input.verdict
	verdict.verdict == "true_positive"
	verdict.confidence >= object.get(data.thresholds.min_confidence, "isolate_host", 0.85)
	input.risk_score >= object.get(data.thresholds, "min_isolate_risk_score", 45)
	object.get(object.get(input, "alert", {}), "severity", 0) >= 10
	not verdict.downgraded
}
