# METADATA
# title: Customer-managed IAM policies must not grant full administrative access
# description: An attached customer-managed policy must not contain an Allow statement with Action "*" on Resource "*". Unattached policies are only flagged when flag_unattached_admin_policies is true. AWS-managed policies such as AdministratorAccess are out of scope.
# custom:
#   controls:
#     - ctrl-cc6-1-014
#     - ctrl-cc6-3-002
#     - ctrl-cc6-3-006
#   cis_aws_foundations_v3:
#     - "1.16"
#   schedule: "0 */6 * * *"

package compliance_framework.iam_deny_full_admin_policies

import future.keywords.in

# data.* keys used here come from policies/data.json, which Regal doesn't read, so their
# references carry a line-scoped Regal ignore for the unresolved-reference rule.

in_scope if input.attachment_count > 0

in_scope if data.flag_unattached_admin_policies == true # regal ignore:unresolved-reference

statement_label(s, _) := s.sid if s.sid != ""

statement_label(s, i) := sprintf("#%d", [i]) if s.sid == ""

violation[{"id": "full_admin_policy", "remarks": sprintf("statement %s allows * on *", [label])}] if {
	input.resource_type == "iam-managed-policy"
	in_scope
	some i, s in input.document.statements
	s.effect == "Allow"
	some action in s.actions
	action in {"*", "*:*"}
	"*" in s.resources
	label := statement_label(s, i)
}

title := "Customer-managed IAM policies must not grant full administrative access"
description := "An attached customer-managed policy must not contain an Allow statement with Action \"*\" on Resource \"*\". Unattached policies are only flagged when flag_unattached_admin_policies is true. AWS-managed policies such as AdministratorAccess are out of scope."

risk_templates := [{
	"name": "Customer policy grants full admin",
	"title": "Customer-managed IAM policy grants *:* on *",
	"statement": "A policy that allows every action on every resource gives each attached identity full control of the account, defeating least privilege and segregation of duties.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["full_admin_policy"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-250",
			"title": "Execution with Unnecessary Privileges",
			"url": "https://cwe.mitre.org/data/definitions/250.html",
		},
		{
			"system": "https://attack.mitre.org",
			"external_id": "T1098",
			"title": "Account Manipulation",
			"url": "https://attack.mitre.org/techniques/T1098/",
		},
	],
	"remediation": {
		"title": "Replace the policy with least-privilege permissions",
		"description": "Work out what the attached identities actually do (IAM Access Analyzer policy generation, last-accessed data), replace the policy with one scoped to those actions and resources, and keep full admin for a controlled break-glass role.",
		"tasks": [
			{"title": "List the users, groups and roles the policy is attached to"},
			{"title": "Generate a scoped policy from CloudTrail activity with IAM Access Analyzer"},
			{"title": "Replace the *:* statement with the scoped permissions"},
			{"title": "Keep full administrative access only in a monitored break-glass role"},
		],
	},
}]
