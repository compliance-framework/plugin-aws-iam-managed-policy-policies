package compliance_framework.iam_deny_full_admin_policies

stmt(sid, effect, actions, resources) := {
	"sid": sid,
	"effect": effect,
	"actions": actions,
	"not_actions": [],
	"resources": resources,
	"not_resources": [],
}

policy(attachments, statements) := {
	"resource_type": "iam-managed-policy",
	"attachment_count": attachments,
	"document": {"version": "2012-10-17", "statements": statements},
}

test_iam_deny_full_admin_policies_pass_scoped if {
	count(violation) == 0 with input as policy(1, [stmt("", "Allow", ["s3:GetObject"], ["arn:aws:s3:::bucket/*"])])
		with data.flag_unattached_admin_policies as false # regal ignore:unresolved-reference
}

test_iam_deny_full_admin_policies_pass_service_wildcard if {
	count(violation) == 0 with input as policy(1, [stmt("", "Allow", ["s3:*"], ["*"])])
		with data.flag_unattached_admin_policies as false # regal ignore:unresolved-reference
}

test_iam_deny_full_admin_policies_fail if {
	violation[{"id": "full_admin_policy", "remarks": "statement Admin allows * on *"}] with input as policy(1, [stmt("Admin", "Allow", ["*"], ["*"])])
		with data.flag_unattached_admin_policies as false # regal ignore:unresolved-reference
}

test_iam_deny_full_admin_policies_fail_star_colon_star_unnamed if {
	violation[{"id": "full_admin_policy", "remarks": "statement #1 allows * on *"}] with input as policy(2, [
		stmt("", "Allow", ["s3:GetObject"], ["*"]),
		stmt("", "Allow", ["*:*"], ["*"]),
	])
		with data.flag_unattached_admin_policies as false # regal ignore:unresolved-reference
}

test_iam_deny_full_admin_policies_deny_statement_ignored if {
	count(violation) == 0 with input as policy(1, [stmt("", "Deny", ["*"], ["*"])])
		with data.flag_unattached_admin_policies as false # regal ignore:unresolved-reference
}

test_iam_deny_full_admin_policies_boundary_unattached_passes if {
	count(violation) == 0 with input as policy(0, [stmt("", "Allow", ["*"], ["*"])])
		with data.flag_unattached_admin_policies as false # regal ignore:unresolved-reference
}

test_iam_deny_full_admin_policies_boundary_one_attachment_fails if {
	count(violation) == 1 with input as policy(1, [stmt("", "Allow", ["*"], ["*"])])
		with data.flag_unattached_admin_policies as false # regal ignore:unresolved-reference
}

test_iam_deny_full_admin_policies_unattached_flagged_when_configured if {
	count(violation) == 1 with input as policy(0, [stmt("", "Allow", ["*"], ["*"])])
		with data.flag_unattached_admin_policies as true # regal ignore:unresolved-reference
}
