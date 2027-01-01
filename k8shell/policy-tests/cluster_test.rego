package cluster_test

import rego.v1

tc_users := {
    "alice": {"username": "alice", "organization": "acme", "roles": ["clusters"]},
    "dave": {"username": "dave", "organization": "acme", "roles": []},
    "orga": {"username": "orga", "organization": "acme", "roles": ["org-admin"]},
    "devadm": {"username": "devadm", "organization": "acme", "roles": ["developer-admin"]},
    "root": {"username": "root", "organization": "acme", "roles": ["admin"]},
    "carol": {"username": "carol", "organization": "globex", "roles": ["clusters"]},
    "ivan": {"username": "ivan", "organization": "acme", "roles": ["cluster-inject"]},
    "sara": {"username": "sara", "organization": "acme", "roles": ["cluster-standalone"]},
    "lena": {"username": "lena", "organization": "acme", "roles": ["local-standalone", "local-inject"]},
}

tc_enrich(name) := tc_users[name]

tc_subject(name) := {"username": name, "roles": tc_users[name].roles, "org": tc_users[name].organization}

tc_input(action, who, owner) := {
    "action": action,
    "subject": tc_subject(who),
    "resource": {"type": "cluster", "id": "tc-0123456789", "attributes": {"owner": owner}},
    "context": {},
}

create_input(who, owner) := {
    "action": "cluster:create",
    "subject": tc_subject(who),
    "resource": {"type": "cluster", "attributes": {"owner": owner}},
    "context": {"plan": "small"},
}

list_input(who, attrs) := {
    "action": "cluster:list",
    "subject": tc_subject(who),
    "resource": {"type": "cluster", "attributes": attrs},
    "context": {},
}

allowed(inp) if {
    data.cluster.allow with input as inp with enrich.user as tc_enrich
}

obligations(inp) := o if {
    o := data.cluster.obligations with input as inp with enrich.user as tc_enrich
}

test_role_holder_creates_own if allowed(create_input("alice", "alice"))

test_without_role_cannot_create if not allowed(create_input("dave", "dave"))

test_role_holder_cannot_create_for_others if not allowed(create_input("alice", "dave"))

test_group_admin_cannot_create_for_others if not allowed(create_input("devadm", "dave"))

test_org_admin_creates_for_org_users if {
    allowed(create_input("orga", "dave"))
    allowed(create_input("orga", "alice"))
    allowed(create_input("orga", "orga"))
}

test_org_admin_not_for_other_org_or_admin if {
    not allowed(create_input("orga", "carol"))
    not allowed(create_input("orga", "root"))
    not allowed(tc_input("cluster:kubeconfig", "orga", "root"))
}

test_admin_everything if {
    allowed(create_input("root", "carol"))
    allowed(tc_input("cluster:delete", "root", "carol"))
    allowed(tc_input("cluster:kubeconfig", "root", "alice"))
}

test_owner_reads_deletes_and_gets_kubeconfig if {
    allowed(tc_input("cluster:read", "alice", "alice"))
    allowed(tc_input("cluster:delete", "alice", "alice"))
    allowed(tc_input("cluster:kubeconfig", "alice", "alice"))
}

test_owner_without_role_reads_and_deletes_only if {
    allowed(tc_input("cluster:read", "dave", "dave"))
    allowed(tc_input("cluster:delete", "dave", "dave"))
    not allowed(tc_input("cluster:kubeconfig", "dave", "dave"))
}

test_others_have_no_access if {
    not allowed(tc_input("cluster:read", "alice", "dave"))
    not allowed(tc_input("cluster:delete", "dave", "alice"))
    not allowed(tc_input("cluster:kubeconfig", "devadm", "alice"))
    not allowed(tc_input("cluster:read", "carol", "alice"))
}

test_org_admin_manages_org_clusters if {
    allowed(tc_input("cluster:read", "orga", "alice"))
    allowed(tc_input("cluster:kubeconfig", "orga", "dave"))
    allowed(tc_input("cluster:delete", "orga", "alice"))
    not allowed(tc_input("cluster:delete", "orga", "carol"))
}

test_list_plain_user_own_only if {
    allowed(list_input("alice", {}))
    allowed(list_input("alice", {"owner": "alice"}))
    not allowed(list_input("alice", {"owner": "dave"}))
    obligations(list_input("alice", {})) == {"org": "acme", "username": "alice"}
}

test_list_org_admin_org_scoped if {
    allowed(list_input("orga", {}))
    allowed(list_input("orga", {"owner": "dave"}))
    not allowed(list_input("orga", {"owner": "carol"}))
    not allowed(list_input("orga", {"owner": "root"}))
    obligations(list_input("orga", {})) == {"org": "acme", "exclude_roles": ["admin"]}
}

test_list_admin_unscoped if {
    allowed(list_input("root", {"owner": "carol"}))
    obligations(list_input("root", {})) == {}
}

test_proxy_owner_only if {
    allowed(tc_input("cluster:proxy", "alice", "alice"))
    allowed(tc_input("cluster:proxy", "root", "root"))
    not allowed(tc_input("cluster:proxy", "dave", "dave"))
    not allowed(tc_input("cluster:proxy", "root", "alice"))
    not allowed(tc_input("cluster:proxy", "orga", "alice"))
    not allowed(tc_input("cluster:proxy", "carol", "alice"))
    not allowed(tc_input("cluster:proxy", "devadm", "alice"))
}

plans_input(who, org) := {
    "action": "clusterplans:write",
    "subject": tc_subject(who),
    "resource": {"type": "clusterplan", "attributes": {"org": org}},
    "context": {},
}

test_admin_manages_any_organizations_plans if {
    allowed(plans_input("root", "acme"))
    allowed(plans_input("root", "globex"))
}

test_org_admin_manages_own_organizations_plans if allowed(plans_input("orga", "acme"))

test_org_admin_not_other_organizations_plans if not allowed(plans_input("orga", "globex"))

test_users_do_not_manage_plans if {
    not allowed(plans_input("alice", "acme"))
    not allowed(plans_input("dave", "acme"))
}

plans_list_input(who) := {
    "action": "clusterplans:list",
    "subject": tc_subject(who),
    "resource": {"type": "clusterplan", "attributes": {"org": ""}},
    "context": {},
}

test_admin_lists_every_organizations_plans if {
    allowed(plans_list_input("root"))
    not obligations(plans_list_input("root")).org
}

test_org_admin_lists_own_organizations_plans if {
    allowed(plans_list_input("orga"))
    obligations(plans_list_input("orga")).org == "acme"
}

test_users_do_not_list_plans if not allowed(plans_list_input("alice"))

# --- cluster:workspace (k8shell#60, roles k8shell#73) ---

# either role for workspaces in the owner's clusters, without the cluster role
test_workspace_owner_with_a_cluster_workspace_role if {
    allowed(tc_input("cluster:workspace", "ivan", "ivan"))
    allowed(tc_input("cluster:workspace", "sara", "sara"))
}

# the cluster role alone, the local roles or none are not enough
test_workspace_owner_without_a_cluster_workspace_role if {
    not allowed(tc_input("cluster:workspace", "alice", "alice"))
    not allowed(tc_input("cluster:workspace", "lena", "lena"))
    not allowed(tc_input("cluster:workspace", "dave", "dave"))
}

test_workspace_not_in_others_clusters if {
    not allowed(tc_input("cluster:workspace", "alice", "dave"))
    not allowed(tc_input("cluster:workspace", "ivan", "sara"))
    not allowed(tc_input("cluster:workspace", "devadm", "alice"))
    not allowed(tc_input("cluster:workspace", "carol", "alice"))
}

test_workspace_org_admin_for_org_users if {
    allowed(tc_input("cluster:workspace", "orga", "alice"))
    allowed(tc_input("cluster:workspace", "orga", "dave"))
    allowed(tc_input("cluster:workspace", "orga", "ivan"))
    not allowed(tc_input("cluster:workspace", "orga", "carol"))
    not allowed(tc_input("cluster:workspace", "orga", "root"))
}

test_workspace_admin if allowed(tc_input("cluster:workspace", "root", "alice"))
