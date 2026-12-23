package workspace_roles_test

import rego.v1

# The roles for creating workspaces (k8shell#73): workspace:create and
# workspace:provision need the owner's role for the workspace's mode and
# location, local (k8shell's cluster) or cluster (a user's cluster,
# context.cluster set, k8shell#60). Admin owners need none.

wr_user(name, roles) := {"username": name, "organization": "acme", "roles": roles}

wr_users := {
    "none": wr_user("none", []),
    "ls": wr_user("ls", ["local-standalone"]),
    "li": wr_user("li", ["local-inject"]),
    "cs": wr_user("cs", ["cluster-standalone"]),
    "ci": wr_user("ci", ["cluster-inject"]),
    "all": wr_user("all", ["local-standalone", "local-inject", "cluster-standalone", "cluster-inject"]),
    "dev": wr_user("dev", ["developer"]),
    "clu": wr_user("clu", ["clusters"]),
    "lsgit": wr_user("lsgit", ["local-standalone", "git-workspace"]),
    "root": wr_user("root", ["admin"]),
    "rootgit": wr_user("rootgit", ["admin", "git-workspace"]),
    "orga": wr_user("orga", ["org-admin"]),
    "orgals": wr_user("orgals", ["org-admin", "local-standalone"]),
    "arcadm": wr_user("arcadm", ["arc-admin"]),
    "arcli": wr_user("arcli", ["arc-user", "local-inject"]),
    "arcnone": wr_user("arcnone", ["arc-user"]),
}

wr_enrich(name) := wr_users[name]

wr_subject(name) := {"username": name, "roles": wr_users[name].roles, "org": wr_users[name].organization}

# the user holding only the role for each location and mode
role_user := {
    "local": {"standalone": "ls", "inject": "li"},
    "cluster": {"standalone": "cs", "inject": "ci"},
}

single_role_users := {"ls", "li", "cs", "ci"}

cluster_ctx("cluster") := {"cluster": "tc-0123456789"}

cluster_ctx("local") := {}

ctx(mode, location, source) := object.union({"mode": mode, "source": source}, cluster_ctx(location))

create_input(who, owner, context) := {
    "action": "workspace:create",
    "subject": wr_subject(who),
    "resource": {"type": "workspace", "attributes": {"owner": owner}},
    "context": context,
}

# the provisioner evaluates workspace:provision with the owner's token
# with a blueprint every user may use
provision_input(owner, context) := provision_input_roles(owner, context, `["*"]`)

# with a blueprint naming roles (a JSON array, as the provisioner sends them)
provision_input_roles(owner, context, roles) := {
    "action": "workspace:provision",
    "subject": wr_subject(owner),
    "resource": {"type": "workspace", "id": "w", "attributes": {"owner": owner}},
    "context": object.union(
        {
            "blueprint": "metadata: {name: ubuntu}", "blueprint_roles": roles,
            "workload_name": "web", "workload_namespace": "shop", "workload_kind": "deployment",
        },
        context,
    ),
}

denied(inp) if {
    data.workspace.deny with input as inp with enrich.user as wr_enrich
}

allowed(inp) if {
    data.workspace.allow with input as inp with enrich.user as wr_enrich
    not denied(inp)
}

# create and provision for oneself
both_allowed(owner, context) if {
    allowed(create_input(owner, owner, context))
    allowed(provision_input(owner, context))
}

neither_allowed(owner, context) if {
    not allowed(create_input(owner, owner, context))
    not allowed(provision_input(owner, context))
}

# each mode and location needs its own role, and no other single role will do
test_each_mode_and_location_needs_its_role if {
    every location, modes in role_user {
        every mode, owner in modes {
            both_allowed(owner, ctx(mode, location, "catalog"))
            every other in single_role_users - {owner} {
                neither_allowed(other, ctx(mode, location, "catalog"))
            }
        }
    }
}

test_all_four_roles if {
    every location, modes in role_user {
        every mode, _ in modes {
            both_allowed("all", ctx(mode, location, "catalog"))
        }
    }
}

# no role, the old developer role and the cluster role give no workspaces
test_other_roles_give_none if {
    every owner in {"none", "dev", "clu"} {
        every location, modes in role_user {
            every mode, _ in modes {
                neither_allowed(owner, ctx(mode, location, "catalog"))
            }
        }
    }
}

test_admin_owner_needs_no_role if {
    every location, modes in role_user {
        every mode, _ in modes {
            both_allowed("root", ctx(mode, location, "catalog"))
        }
    }
}

# git-sourced workspaces need git-workspace on top, admins too
test_git_needs_git_workspace_too if {
    both_allowed("lsgit", ctx("standalone", "local", "git"))
    neither_allowed("ls", ctx("standalone", "local", "git"))
    neither_allowed("lsgit", ctx("inject", "local", "git"))
    neither_allowed("root", ctx("standalone", "local", "git"))
    both_allowed("rootgit", ctx("inject", "cluster", "git"))
}

# an org-admin or <group>-admin creating for a user: the user's roles count,
# not the creator's
test_org_admin_creates_by_the_owners_roles if {
    allowed(create_input("orga", "li", ctx("inject", "local", "catalog")))
    allowed(create_input("orga", "ci", ctx("inject", "cluster", "catalog")))
    allowed(create_input("orga", "cs", ctx("standalone", "cluster", "catalog")))
    not allowed(create_input("orga", "ls", ctx("inject", "local", "catalog")))
    not allowed(create_input("orga", "none", ctx("standalone", "local", "catalog")))
}

# org-admins are not exempt: their own workspaces need the roles too
test_org_admin_own_workspace_needs_a_role if {
    neither_allowed("orga", ctx("standalone", "local", "catalog"))
}

test_group_admin_creates_by_the_owners_roles if {
    allowed(create_input("arcadm", "arcli", ctx("inject", "local", "catalog")))
    not allowed(create_input("arcadm", "arcli", ctx("standalone", "local", "catalog")))
    not allowed(create_input("arcadm", "arcnone", ctx("inject", "local", "catalog")))
}

# an unknown mode has no role and is refused (the contract rejects one before
# the policy sees it)
test_unknown_mode_refused if neither_allowed("all", {"mode": "other", "source": "catalog"})

# the roles a blueprint names limit standalone catalog workspaces
# (k8shell#74); inject mode doesn't pick a blueprint from the catalog
test_blueprint_roles_apply if {
    standalone := ctx("standalone", "local", "catalog")
    not allowed(provision_input_roles("ls", standalone, `[]`))
    not allowed(provision_input_roles("ls", standalone, `["qa"]`))
    allowed(provision_input_roles("ls", standalone, `["qa", "local-standalone"]`))
    allowed(provision_input_roles("ls", standalone, `["*"]`))
    allowed(provision_input_roles("li", ctx("inject", "local", "catalog"), `[]`))
}

# admins and org-admins may use every blueprint they can see (an org-admin
# still needs the role for the workspace's mode, k8shell#73)
test_blueprint_roles_admins_exempt if {
    standalone := ctx("standalone", "local", "catalog")
    allowed(provision_input_roles("root", standalone, `[]`))
    allowed(provision_input_roles("orgals", standalone, `[]`))
}

# without the blueprint's roles a standalone catalog workspace is refused
test_blueprint_roles_missing_refused if {
    inp := json.remove(provision_input("ls", ctx("standalone", "local", "catalog")), ["context/blueprint_roles"])
    denied(inp)
    not denied(json.remove(provision_input("root", ctx("standalone", "local", "catalog")), ["context/blueprint_roles"]))
}

# an owner who can't be looked up (enrich.user undefined, e.g. identity not
# answering) is refused, not let through
test_unknown_owner_refused if {
    denied({
        "action": "workspace:create",
        "subject": {"username": "ghost", "roles": ["local-standalone"], "org": "acme"},
        "resource": {"type": "workspace", "attributes": {"owner": "ghost"}},
        "context": ctx("standalone", "local", "catalog"),
    })
}
