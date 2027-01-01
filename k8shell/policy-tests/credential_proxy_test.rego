package credential_proxy_test

import rego.v1

# registry:pull, registry:push, kubernetes:proxy and http:request follow the same rule

repository := {"type": "image-repository", "id": "ghcr.io/acme/app", "attributes": {"host": "ghcr.io"}}

resources := {
    "registry:pull": repository,
    "registry:push": repository,
    "kubernetes:proxy": {"type": "namespace", "id": "team-a"},
    "http:request": {
        "type": "url",
        "id": "api.example.com/v1/items",
        "attributes": {"host": "api.example.com", "path": "/v1/items", "method": "GET"},
    },
}

actions := {"registry:pull", "registry:push", "kubernetes:proxy", "http:request"}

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

allowed(inp) if {
    startswith(inp.action, "http:")
    data.http.allow with input as inp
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

# who may store which credentials

mock_user(name) := {"username": name, "organization": "default", "roles": []}

write_credential(username, target, credential_type) := {
    "action": "user:write",
    "subject": {"username": username, "roles": [], "org": "default"},
    "resource": {"type": "user", "id": target},
    "context": {"data_type": "credentials", "credential_type": credential_type},
}

test_own_credentials if {
    every type in {"git", "registry", "http"} {
        data.user.allow with input as write_credential("alice", "alice", type) with enrich.user as mock_user
        not data.user.allow with input as write_credential("alice", "carol", type) with enrich.user as mock_user
    }
    not data.user.allow with input as write_credential("alice", "alice", "kubernetes") with enrich.user as mock_user
}
