package credential_proxy_test

import rego.v1

# registry:pull, registry:push and kubernetes:proxy follow the same rule

repository := {"type": "image-repository", "id": "ghcr.io/acme/app", "attributes": {"host": "ghcr.io"}}

resources := {
    "registry:pull": repository,
    "registry:push": repository,
    "kubernetes:proxy": {"type": "namespace", "id": "team-a"},
}

actions := {"registry:pull", "registry:push", "kubernetes:proxy"}

req(action, username, roles, context) := {
    "action": action,
    "subject": {"username": username, "roles": roles, "org": "default"},
    "resource": resources[action],
    "context": context,
}

allowed(inp) if {
    startswith(inp.action, "registry:")
    data.registry.allow with input as inp
}

allowed(inp) if {
    startswith(inp.action, "kubernetes:")
    data.kubernetes.allow with input as inp
}

own(username) := {"workspace": "ws", "workspace_owner": username}

test_own_workspace_allowed if {
    every action in actions { allowed(req(action, "alice", [], own("alice"))) }
}

test_admin_from_own_workspace_allowed if {
    every action in actions { allowed(req(action, "root", ["admin"], own("root"))) }
}

test_other_users_workspace_denied if {
    every action in actions {
        not allowed(req(action, "alice", [], own("carol")))
        not allowed(req(action, "root", ["admin"], own("alice")))
        not allowed(req(action, "orga", ["org-admin", "developer-admin"], own("alice")))
    }
}

test_unbound_request_denied if {
    every action in actions {
        not allowed(req(action, "alice", [], {}))
        not allowed(req(action, "root", ["admin"], {"workspace": ""}))
        not allowed(req(action, "alice", [], {"workspace": "ws"}))
        not allowed(req(action, "", [], own("")))
    }
}

test_wrong_resource_denied if {
    every action in actions {
        inp := req(action, "alice", [], own("alice"))
        not allowed(object.union(inp, {"resource": {"type": "workspace"}}))
        not allowed(object.union(inp, {"resource": {"id": ""}}))
    }
}

test_other_action_denied if {
    inp := req("registry:pull", "alice", [], own("alice"))
    not allowed(object.union(inp, {"action": "registry:delete"}))
}
