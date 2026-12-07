# plugin-aws-iam-managed-policy-policies

OPA policy bundle for [plugin-aws-iam](https://github.com/compliance-framework/plugin-aws-iam). Customer-managed AWS IAM policy checks. Evaluated against each `iam-managed-policy` subject.

The plugin runs this bundle against the right subjects because its name contains `iam-managed-policy-policies`.

## Policies

| Policy | Checks that | SOC 2 controls | CIS AWS v3 |
|--------|-------------|----------------|------------|
| `iam_deny_full_admin_policies` | Customer-managed IAM policies must not grant full administrative access | ctrl-cc6-1-014, ctrl-cc6-3-002, ctrl-cc6-3-006 | 1.16 |

The full mapping, with the input fields each policy reads, is in plugin-aws-iam's `docs/control-mapping.md`.

## data.json reference

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `flag_unattached_admin_policies` | `bool` | `false` | Also flag `*:*` policies that are not attached to anything |

The CCF agent does not read `data.json` from OCI bundles: copy every key into the agent's `policy_data` (see plugin-aws-iam's `examples/agent-config.yaml`).

## Development

```sh
make test       # opa test policies
make validate   # opa check policies
make build      # dist/bundle.tar.gz
```

CI also runs `opa fmt`, `opa check --strict` and Regal.

## Adding a policy

1. Add `policies/iam_<check>.rego` with package `compliance_framework.iam_<check>`, a `# METADATA` block whose `custom.controls` lists at least one control ID, `title`, `description` and `risk_templates` whose `violation_ids` match the rule's `id`s.
2. Guard every rule with `input.resource_type == "iam-managed-policy"`, and write negations as `not input.x == value` so a missing field is a violation.
3. Read every threshold from `data` and add its default to `policies/data.json`.
4. Add `policies/iam_<check>_test.rego` with a passing test, a failing test and boundary tests for each threshold. Pin the clock with `with time.now_ns as ...` for date checks.
