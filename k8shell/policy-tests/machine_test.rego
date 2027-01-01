package machine_test

import rego.v1

m_subject(roles) := {"username": "u", "roles": roles, "org": "acme"}

m_input(action, roles, org) := {
    "action": action,
    "subject": m_subject(roles),
    "resource": {"type": "machine", "id": "m-0123456789", "attributes": {"org": org}},
    "context": {},
}

list_input(roles, attrs) := {
    "action": "machine:list",
    "subject": m_subject(roles),
    "resource": {"type": "machine", "attributes": attrs},
    "context": {},
}

register_input(roles, org) := {
    "action": "machine:register",
    "subject": m_subject(roles),
    "resource": {"type": "machine", "attributes": {"org": org}},
    "context": {},
}

test_admin_may_do_everything_anywhere if {
    every org in ["acme", "other"] {
        data.machine.allow with input as list_input(["admin"], {"org": org})
        data.machine.allow with input as m_input("machine:read", ["admin"], org)
        data.machine.allow with input as m_input("machine:delete", ["admin"], org)
        data.machine.allow with input as m_input("machine:enrol", ["admin"], org)
        data.machine.allow with input as m_input("machine:update", ["admin"], org)
        data.machine.allow with input as register_input(["admin"], org)
    }
    data.machine.allow with input as list_input(["admin"], {})
    data.machine.obligations == {} with input as list_input(["admin"], {})
}

test_org_admin_own_organization if {
    data.machine.allow with input as m_input("machine:read", ["org-admin"], "acme")
    data.machine.allow with input as m_input("machine:delete", ["org-admin"], "acme")
    data.machine.allow with input as m_input("machine:enrol", ["org-admin"], "acme")
    data.machine.allow with input as m_input("machine:update", ["org-admin"], "acme")
    data.machine.allow with input as register_input(["org-admin"], "acme")
    data.machine.allow with input as list_input(["org-admin"], {})
    data.machine.obligations == {"org": "acme"} with input as list_input(["org-admin"], {})
}

test_org_admin_not_other_organization if {
    not data.machine.allow with input as m_input("machine:read", ["org-admin"], "other")
    not data.machine.allow with input as m_input("machine:delete", ["org-admin"], "other")
    not data.machine.allow with input as m_input("machine:enrol", ["org-admin"], "other")
    not data.machine.allow with input as register_input(["org-admin"], "other")
    not data.machine.allow with input as m_input("machine:update", ["org-admin"], "other")
    # listing another organization still yields only their own
    data.machine.obligations == {"org": "acme"} with input as list_input(["org-admin"], {"org": "other"})
}

test_others_may_do_nothing if {
    every roles in [[], ["developer-admin"], ["clusters"]] {
        not data.machine.allow with input as list_input(roles, {})
        not data.machine.allow with input as m_input("machine:read", roles, "acme")
        not data.machine.allow with input as m_input("machine:delete", roles, "acme")
        not data.machine.allow with input as m_input("machine:enrol", roles, "acme")
        not data.machine.allow with input as m_input("machine:update", roles, "acme")
        not data.machine.allow with input as register_input(roles, "acme")
    }
}

test_unknown_action_denied if {
    not data.machine.allow with input as m_input("machine:resize", ["admin"], "acme")
    not data.machine.allow with input as m_input("machine:create", ["org-admin"], "acme")
}
