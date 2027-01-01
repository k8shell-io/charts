package machine

import rego.v1
import data.common

default allow := false

# --- machine:list, machine:register, machine:read, machine:update, machine:delete, machine:enrol ---
#
# Machines (k8shell#55) are hosts an organization registers for its
# clusters: Sysbox and the host agent, for its clusters' worker containers.
# A machine belongs to exactly one organization (resource.attributes.org).
# Admins manage every organization's machines, org-admins their own
# organization's. machine:update changes a machine's description and agent
# address; machine:enrol issues a new enrolment token for a machine's host
# agent.

machine_actions := {"machine:list", "machine:register", "machine:read", "machine:update", "machine:delete", "machine:enrol"}

allow if {
    input.action in machine_actions
    common.is_admin(input.subject)
}

allow if {
    input.action in {"machine:register", "machine:read", "machine:update", "machine:delete", "machine:enrol"}
    common.is_org_admin(input.subject)
    input.resource.attributes.org == input.subject.org
}

# an org-admin lists their organization's machines (the obligation below),
# whatever organization the request names
allow if {
    input.action == "machine:list"
    common.is_org_admin(input.subject)
}

obligations["org"] := input.subject.org if {
    input.action == "machine:list"
    not common.is_admin(input.subject)
}
