package role_test

import rego.v1

role_subject(roles, org) := {"username": "u", "roles": roles, "org": org}

list_input(subject, attrs) := {
    "action": "role:list",
    "subject": subject,
    "resource": {"type": "role", "attributes": attrs},
    "context": {},
}

global_roles(inp) := value if {
    value := data.role.obligations.global_roles with input as inp
}

# admins see global roles in every listing
test_admin_sees_global_roles if global_roles(list_input(role_subject(["admin"], "acme"), {})) == "true"

test_admin_picker_sees_global_roles if {
    global_roles(list_input(role_subject(["admin"], "acme"), {"purpose": "assign"})) == "true"
}

# org-admins see them in a roles picker (k8shell#74), not in their role list
test_org_admin_picker_sees_global_roles if {
    global_roles(list_input(role_subject(["org-admin"], "acme"), {"purpose": "assign"})) == "true"
}

test_org_admin_list_without_global_roles if {
    not global_roles(list_input(role_subject(["org-admin"], "acme"), {}))
}

test_user_picker_without_global_roles if {
    not global_roles(list_input(role_subject(["local-standalone"], "acme"), {"purpose": "assign"}))
}
