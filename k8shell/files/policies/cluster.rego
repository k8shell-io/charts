package cluster

import rego.v1
import data.common

# Clusters (cluster:* actions, see common's pkg/authz/cluster.go):
# users holding common.cluster_role create clusters for themselves and use
# them, users holding one of common.cluster_workspace_roles create workspaces
# in their clusters;
# org-admins create and manage them for the users of their organization;
# admins everything. The per-user limit is the provisioner's, not a policy.

default allow := false

# admins may perform any cluster action but cluster:proxy (below)
allow if {
    common.is_admin(input.subject)
    input.action != "cluster:proxy"
}

# --- clusterplans:write, clusterplans:list (k8shell#66) ---
#
# An organization's cluster plans, and the roles that may use them: admins
# manage any organization's (the rule above), org-admins their own's. Which
# plans a user may create clusters from is the plans' roles, enforced by the
# API server.

allow if {
    input.action == "clusterplans:write"
    common.is_org_admin(input.subject)
    input.resource.attributes.org == input.subject.org
}

# clusterplans:list: the plans of every organization for admins (the rule
# above), of their own organization for org-admins (the obligation)
allow if {
    input.action == "clusterplans:list"
    common.is_org_admin(input.subject)
}

obligations["org"] := input.subject.org if {
    input.action == "clusterplans:list"
    not common.is_admin(input.subject)
}

# a user holding the role creates a cluster for themselves
allow if {
    input.action == "cluster:create"
    input.resource.attributes.owner == input.subject.username
    common.cluster_role in input.subject.roles
}

# owners read and delete their own clusters, also after the role was taken
# away (so that they can clean up)
allow if {
    input.action in {"cluster:read", "cluster:delete"}
    input.resource.attributes.owner == input.subject.username
}

# the admin kubeconfig is using the cluster: the owner needs the role
allow if {
    input.action == "cluster:kubeconfig"
    input.resource.attributes.owner == input.subject.username
    common.cluster_role in input.subject.roles
}

# a workspace in the cluster (k8shell#60), and listing the cluster's
# namespaces and workloads open to one: the owner needs one of the roles for
# workspaces in their clusters (k8shell#73), cluster-standalone or
# cluster-inject, but not the cluster role, so a user an org-admin created a
# cluster for can work in it through workspaces without its kubeconfig. Which
# mode the workspace may have is workspace:create's (workspace_access.rego).
# Org-admins create them on the owner's behalf (org_admin_actions below),
# admins too (the first rule). The workspace always belongs to the cluster's
# owner: the provisioner refuses anyone else.
allow if {
    input.action == "cluster:workspace"
    input.resource.attributes.owner == input.subject.username
    some role in common.cluster_workspace_roles
    role in input.subject.roles
}

# the cluster's ingress through the API server (browser route) is the
# owner's only: neither org-admins nor admins browse other users' clusters.
# The owner needs the role, like for the kubeconfig (an admin owner doesn't).
allow if {
    input.action == "cluster:proxy"
    input.resource.attributes.owner == input.subject.username
    common.cluster_role in input.subject.roles
}

allow if {
    input.action == "cluster:proxy"
    input.resource.attributes.owner == input.subject.username
    common.is_admin(input.subject)
}

# an org-admin creates (whether or not the user holds the role), reads,
# deletes, gets the kubeconfig of and creates workspaces in clusters of users
# in their own organization; a full site admin's clusters stay off limits
org_admin_actions := {"cluster:create", "cluster:read", "cluster:kubeconfig", "cluster:delete", "cluster:workspace"}

allow if {
    input.action in org_admin_actions
    org_admin_of(input.resource.attributes.owner)
}

org_admin_of(username) if {
    common.is_org_admin(input.subject)
    owner := enrich.user(username)
    input.subject.org == owner.organization
    not common.protected_admin(owner)
}

# --- cluster:list ---

# anyone may list; what they see is scoped by the obligations below
allow if {
    input.action == "cluster:list"
    not input.resource.attributes.owner
}

allow if {
    input.action == "cluster:list"
    input.resource.attributes.owner == input.subject.username
}

allow if {
    input.action == "cluster:list"
    owner := input.resource.attributes.owner
    owner
    org_admin_of(owner)
}

# a non-admin's listing is scoped to their own organization
obligations["org"] := input.subject.org if {
    input.action == "cluster:list"
    not common.is_admin(input.subject)
}

# an org-admin doesn't see full admins' clusters (off limits, see above)
obligations["exclude_roles"] := ["admin"] if {
    input.action == "cluster:list"
    common.is_org_admin(input.subject)
    not common.is_admin(input.subject)
}

# everyone else sees only their own clusters
obligations["username"] := input.subject.username if {
    input.action == "cluster:list"
    not common.is_admin(input.subject)
    not common.is_org_admin(input.subject)
}
