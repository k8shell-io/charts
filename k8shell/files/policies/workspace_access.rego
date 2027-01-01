package workspace

import rego.v1
import data.common

default allow := false

# admins may perform any workspace action
allow if common.is_admin(input.subject)

# workspace actions scoped to a single resource's owner; workspace:list is
# handled separately in workspace_list.rego since it has no single owner
owner_scoped_actions := {"workspace:provision", "workspace:create",
    "workspace:read", "workspace:delete", "workspace:connect",
    "workspace:files", "workspace:app"}

# running a command through the API (k8shell#76): the owner only. The API
# server refuses everybody else as well, admins included
allow if {
    input.action == "workspace:exec"
    input.resource.attributes.owner == input.subject.username
}

# users may perform any owner-scoped workspace action on resources they own
allow if {
    input.action in owner_scoped_actions
    input.resource.attributes.owner == input.subject.username
}

# a <group>-admin can perform any owner-scoped workspace action on resources
# owned by their managed <group>-user accounts
allow if {
    input.action in owner_scoped_actions
    common.managed_by_group_admin(input.subject, enrich.user(input.resource.attributes.owner))
}

# --- workspace:update ---

# cpu, memory, network, proxy, and schedule are the mutable
# runtime-configuration slices a workspace can be updated on;
# workspace:update is evaluated once per data_type (see the contract comment
# at the top of this file), so this set gates each evaluation independently
update_data_types := {"cpu", "memory", "network", "proxy", "schedule"}

# owner_update_data_types is the subset of update_data_types a plain owner
# may update on their own workspace. "proxy" (network.webProxy, which in
# turn authorizes the {port}--{workspace} port-forward proxy) is the owner's
# to open up or lock down; cpu/memory/network stay admin/org-admin only.
# "schedule" (overriding a running workspace's expiry "to" and grace
# periods, or reverting to the blueprint's schedule) also stays
# admin/org-admin only: the provisioner does not authorize it and there is no
# obligation capping how far "to" may move, so letting owners do it would let
# them extend their own workspace indefinitely.
owner_update_data_types := {"proxy"}

# owners may update the owner-updatable slices of their own workspace; unlike
# owner_scoped_actions this is not extended to <group>-admins — only full
# site admins (blanket rule above) and org-admins (rule below) may do it on
# someone else's workspace
allow if {
    input.action == "workspace:update"
    input.context.data_type in owner_update_data_types
    input.resource.attributes.owner == input.subject.username
}

# an org-admin can update any of the mutable slices for a workspace owned by
# a user in their own organization; full site admins already cover every
# workspace via the blanket admin rule above. This is intentionally narrower
# than owner_scoped_actions' common.managed_by_group_admin: a plain
# <group>-admin (e.g. "developer-admin") does not get this permission, only
# an org-admin does — and a full site admin's own workspace stays off limits
# to an org-admin, same as common.protected_admin elsewhere
allow if {
    input.action == "workspace:update"
    input.context.data_type in update_data_types
    common.is_org_admin(input.subject)
    owner := enrich.user(input.resource.attributes.owner)
    input.subject.org == owner.organization
    not common.protected_admin(owner)
}

# --- workspace:start:force ---

# workspace:start:force never gates the start itself (the route's own authz
# does); api-server evaluates it on every start and sets force on the
# provisioner's StartWorkspace only when allowed, letting the caller start a
# workspace stopped by schedule expiry. The provisioner does not authorize
# force, so this is the only gate. Plain owners are deliberately left out —
# force-starting past expiry is the same kind of override as
# workspace:update data_type=schedule, which is admin-only too. Full site
# admins are covered by the blanket admin rule above.

# a <group>-admin or org-admin may force-start workspaces owned by accounts
# they manage (see common.managed_by_group_admin: managed <group>-users, peer
# <group>-admins, and for an org-admin everyone in their org); a full site
# admin's workspace stays off limits via common.protected_admin
allow if {
    input.action == "workspace:start:force"
    common.managed_by_group_admin(input.subject, enrich.user(input.resource.attributes.owner))
}

# a <group>-admin or org-admin may also force-start their own workspace
# ("org-admin" ends in "-admin", so common.group_admin_roles covers it)
allow if {
    input.action == "workspace:start:force"
    input.resource.attributes.owner == input.subject.username
    count(common.group_admin_roles(input.subject.roles)) > 0
}

# --- the roles for creating workspaces (k8shell#73) ---

# a workspace needs the role for its mode and location
# (common.workspace_role): local-standalone or local-inject in k8shell's own
# cluster, cluster-standalone or cluster-inject in the owner's own cluster
# (context.cluster set). It is the owner's role that counts, whoever creates
# the workspace: an admin, org-admin or <group>-admin creating it for a user
# goes by that user's roles. Admin owners need none. For a workspace in a
# cluster, the API server also checks cluster:workspace on the cluster
# (cluster.rego), and the cluster must be the owner's.

# workspace:create names the owner; the acting subject may be someone else.
# Written as "not owner_may_have(...)" so that it fails closed: when the
# owner can't be looked up (enrich.user undefined, e.g. identity not
# answering), the request is refused rather than let through.
deny if {
    input.action == "workspace:create"
    not owner_may_have(input.context, input.resource.attributes.owner)
}

owner_may_have(context, username) if {
    owner := enrich.user(username)
    common.holds_workspace_role(context, owner.roles)
}

owner_may_have(_, username) if {
    common.protected_admin(enrich.user(username))
}

# the provisioner evaluates workspace:provision with a token of the owner,
# so the subject is the owner
deny if {
    input.action == "workspace:provision"
    not common.holds_workspace_role(input.context, input.subject.roles)
    not common.is_admin(input.subject)
}

# --- git-source provisioning/creation ---

# git-source provisioning is restricted to users holding the "git-workspace"
# role — same role common.onboarded_via_git_idp gates repo-catalog access
# behind, since a context.source == "git" request supplies an ad hoc
# blueprint from that same repo catalog. Applies regardless of ownership or
# admin status: unlike the roles for creating workspaces above, admins
# need it too.
deny if {
    input.action == "workspace:provision"
    input.context.source == "git"
    not common.git_workspace_role in input.subject.roles
}

# workspace:create's source check is evaluated against the target owner, not
# the acting subject — same as the workspace:create role check above,
# since the resulting workspace (and its git access) belongs to that
# owner, not necessarily to a <group>-admin creating on their behalf
deny if {
    input.action == "workspace:create"
    input.context.source == "git"
    owner := enrich.user(input.resource.attributes.owner)
    not common.git_workspace_role in owner.roles
}

# --- catalog-source provisioning ---

# standalone catalog-source provisioning is restricted to blueprints the
# owner may use (k8shell#74): a blueprint names the roles whose users may use
# it, and the provisioner sends them, as the owner's organization sees them,
# in context.blueprint_roles (a JSON array; "*" is every user). Admins and
# org-admins may use every blueprint they can see. Inject mode is exempt
# because there the blueprint is derived from the target workload, not picked
# from the catalog. Without blueprint_roles the request is refused.
deny if {
    input.action == "workspace:provision"
    input.context.mode == "standalone"
    input.context.source == "catalog"
    owner := enrich.user(input.resource.attributes.owner)
    not blueprint_usable(owner)
}

blueprint_usable(owner) if common.is_admin(owner)

blueprint_usable(owner) if common.is_org_admin(owner)

blueprint_usable(_) if "*" in json.unmarshal(input.context.blueprint_roles)

blueprint_usable(owner) if {
    some role in json.unmarshal(input.context.blueprint_roles)
    role in owner.roles
}

# --- workspace:provision obligations ---

# non-privileged for plain users; full admins and org-admins are exempt
obligations["patch:/securityContext/privileged"] := false if {
    input.action == "workspace:provision"
    not common.is_admin(input.subject)
    not common.is_org_admin(input.subject)
}