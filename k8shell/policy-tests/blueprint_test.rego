package blueprint_test

import rego.v1

bp_subject(roles, org) := {"username": "u", "roles": roles, "org": org}

write_input(subject, attrs) := {
    "action": "blueprints:write",
    "subject": subject,
    "resource": {"type": "blueprint", "attributes": attrs},
    "context": {},
}

allowed(inp) if data.blueprint.allow with input as inp

test_admin_writes_any_org if allowed(write_input(bp_subject(["admin"], "acme"), {"org": "globex"}))

test_org_admin_writes_without_org if allowed(write_input(bp_subject(["org-admin"], "acme"), {}))

test_org_admin_writes_own_org if allowed(write_input(bp_subject(["org-admin"], "acme"), {"org": "acme"}))

test_org_admin_not_other_org if not allowed(write_input(bp_subject(["org-admin"], "acme"), {"org": "globex"}))

test_user_cannot_write if not allowed(write_input(bp_subject(["local-standalone"], "acme"), {"org": "acme"}))
