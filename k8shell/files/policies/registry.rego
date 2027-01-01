package registry

import rego.v1

# registry:pull and registry:push cover the container registry API through
# api-server's registry proxy (push: every request that changes the
# repository, deletes included). The resource is the image repository
# (type "image-repository", id like "ghcr.io/acme/app", attributes.host).

default allow := false

registry_actions := {"registry:pull", "registry:push"}

allow if {
    input.action in registry_actions
    input.resource.type == "image-repository"
    input.resource.id != ""
    input.subject.username != ""
    input.context.workspace != ""
    input.context.workspace_owner == input.subject.username
}
