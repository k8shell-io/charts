package kubernetes

import rego.v1

# kubernetes:proxy covers the Kubernetes API through api-server's Kubernetes
# proxy. The resource is the namespace of the stored credential the request
# uses (type "namespace"); what the request may do is decided by the RBAC of
# the credential's service account.

default allow := false

allow if {
    input.action == "kubernetes:proxy"
    input.resource.type == "namespace"
    input.resource.id != ""
    input.subject.username != ""
    input.context.workspace != ""
    input.context.workspace_owner == input.subject.username
}
