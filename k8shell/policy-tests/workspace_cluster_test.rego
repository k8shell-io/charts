package workspace_cluster_test

import rego.v1

# workspace:create and workspace:provision of a workspace in a user's cluster
# (k8shell#60), injected or standalone: context.cluster set

wc_users := {
    "alice": {"username": "alice", "organization": "acme", "roles": ["clusters"], "blueprints": ["ubuntu"]},
    "bob": {"username": "bob", "organization": "acme", "roles": ["developer"]},
    "both": {"username": "both", "organization": "acme", "roles": ["clusters", "developer"]},
    "dave": {"username": "dave", "organization": "acme", "roles": [], "blueprints": ["ubuntu"]},
    "orga": {"username": "orga", "organization": "acme", "roles": ["org-admin"]},
    "root": {"username": "root", "organization": "acme", "roles": ["admin"]},
}

wc_enrich(name) := wc_users[name]

wc_subject(name) := {"username": name, "roles": wc_users[name].roles, "org": wc_users[name].organization}

create_input(who, owner, ctx) := {
    "action": "workspace:create",
    "subject": wc_subject(who),
    "resource": {"type": "workspace", "attributes": {"owner": owner}},
    "context": ctx,
}

provision_input(owner, ctx) := {
    "action": "workspace:provision",
    "subject": wc_subject(owner),
    "resource": {"type": "workspace", "id": "w", "attributes": {"owner": owner}},
    "context": object.union({"blueprint": "metadata: {name: ubuntu}", "source": "catalog",
        "workload_name": "web", "workload_namespace": "shop", "workload_kind": "deployment"}, ctx),
}

in_cluster := {"mode": "inject", "source": "catalog", "cluster": "tc-0123456789"}

in_k8shell := {"mode": "inject", "source": "catalog"}

standalone_in_cluster := {"mode": "standalone", "source": "catalog", "cluster": "tc-0123456789"}

standalone_in_k8shell := {"mode": "standalone", "source": "catalog"}

denied(inp) if {
    data.workspace.deny with input as inp with enrich.user as wc_enrich
}

allowed(inp) if {
    data.workspace.allow with input as inp with enrich.user as wc_enrich
    not denied(inp)
}

# the cluster role, not the inject role, lets the owner inject into their cluster
test_create_in_cluster_needs_the_cluster_role if {
    allowed(create_input("alice", "alice", in_cluster))
    allowed(create_input("both", "both", in_cluster))
    not allowed(create_input("bob", "bob", in_cluster))
    not allowed(create_input("dave", "dave", in_cluster))
}

# the k8shell cluster's workloads keep needing the inject role
test_create_in_k8shell_cluster_unchanged if {
    not allowed(create_input("alice", "alice", in_k8shell))
    allowed(create_input("bob", "bob", in_k8shell))
}

# an org-admin creating for an owner: the owner's roles count
test_create_in_cluster_by_org_admin if {
    allowed(create_input("orga", "alice", in_cluster))
    not allowed(create_input("orga", "bob", in_cluster))
}

test_create_in_cluster_admin_owner if allowed(create_input("root", "root", in_cluster))

test_provision_in_cluster_needs_the_cluster_role if {
    allowed(provision_input("alice", in_cluster))
    not allowed(provision_input("bob", in_cluster))
    not allowed(provision_input("dave", in_cluster))
    allowed(provision_input("root", in_cluster))
}

test_provision_in_k8shell_cluster_unchanged if {
    not allowed(provision_input("alice", in_k8shell))
    allowed(provision_input("bob", in_k8shell))
}

# a standalone workspace in the owner's cluster needs the cluster role too
test_create_standalone_in_cluster_needs_the_cluster_role if {
    allowed(create_input("alice", "alice", standalone_in_cluster))
    not allowed(create_input("dave", "dave", standalone_in_cluster))
    not allowed(create_input("bob", "bob", standalone_in_cluster))
    allowed(create_input("orga", "alice", standalone_in_cluster))
    not allowed(create_input("orga", "dave", standalone_in_cluster))
}

test_provision_standalone_in_cluster_needs_the_cluster_role if {
    allowed(provision_input("alice", standalone_in_cluster))
    not allowed(provision_input("dave", standalone_in_cluster))
}

# without a cluster, standalone workspaces need no role
test_standalone_in_k8shell_cluster_unchanged if {
    allowed(create_input("dave", "dave", standalone_in_k8shell))
    allowed(provision_input("dave", standalone_in_k8shell))
}
