package http

import rego.v1

# http:request covers requests to HTTPS APIs the gateway sends with the user's
# stored HTTP credential. The resource is what is requested (type "url", id is
# host and path without the query, like "api.example.com/v1/items", with the
# attributes host, path and method). The path is normalized: no "." or ".."
# segments, and only characters that need it are escaped.
#
# To narrow it down, add a condition to the rule, such as
#   input.resource.attributes.method in {"GET", "HEAD"}
#   startswith(input.resource.attributes.path, "/v1/")

default allow := false

allow if {
    input.action == "http:request"
    input.resource.type == "url"
    input.resource.id != ""
    input.subject.username != ""
    input.context.workspace != ""
    input.context.workspace_owner == input.subject.username
}
