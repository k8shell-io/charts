package announcement

import rego.v1
import data.common

default allow := false

# admins can create, update, or delete any announcement, regardless of its
# orgs scope (including global, where orgs is empty)
allow if {
    input.action == "announcement:write"
    common.is_admin(input.subject)
}

# org-admins can create, update, or delete announcements of their own org
# only: the orgs must be exactly their org, so they can neither reach users
# of other organizations (an announcement for their org alongside others is
# an admin's) nor write a global one (empty orgs). See the "orgs" contract
# note: this is the requested scope on create, the current scope on
# update/delete, and on an update that changes the orgs or roles also the
# requested scope.
allow if {
    input.action == "announcement:write"
    common.is_org_admin(input.subject)
    announcement_orgs(input.resource) == {input.subject.org}
}

# announcement_orgs parses the resource's comma-separated "orgs" attribute
# into a set, trimming whitespace around each entry; an absent/empty
# attribute yields the empty set (global scope)
default announcement_orgs(resource) := set()

announcement_orgs(resource) := orgs if {
    raw := object.get(resource.attributes, "orgs", "")
    raw != ""
    orgs := {trim_space(org) | some org in split(raw, ",")}
}
