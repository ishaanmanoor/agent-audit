---
name: infrastructure
description: Docker, Compose, Kubernetes, and Terraform deployment configuration.
always: false
detect:
  files: [Dockerfile, docker-compose.yml, compose.yaml, "*.tf", k8s/]
---

# Infrastructure configuration

Trace how configuration is assembled before reporting a setting. Inspect Terraform source and the rendered plan, then identify the deployment command, Compose file order, Terraform workspace and variables, Kubernetes namespace and overlays, and the network or cloud boundary that exposes each service. Distinguish production inputs from local development overrides using evidence in the files and deployment process.

## Checks

### infrastructure.container.privilege
- **Area:** config
- **Severity guide:** high when a production workload runs as root, enables privileged mode, shares the host network, or mounts a sensitive host path such as the container runtime socket.
- **Look for:** Dockerfile `USER` instructions; Compose `privileged`, `network_mode`, and host mounts; Kubernetes `securityContext`, `hostNetwork`, and `hostPath` settings. Follow workload overlays and the command that applies them.
- **Not a finding when:** the production workload uses a non-root identity and required capabilities only, or a local override is bound to loopback and mounted paths are limited to development files.
- **Fix:** run as a dedicated non-root identity, drop unnecessary capabilities, use isolated networks, and avoid mounting host control sockets.

### infrastructure.exposure.public-endpoint
- **Area:** access-control
- **Severity guide:** high when an administrative or internal service is reachable from a public ingress or address without an intended authorization boundary.
- **Look for:** Kubernetes ingress classes and hosts, cloud load balancer schemes, security-group CIDRs, and how the target application authenticates callers. Public exposure is context-dependent; a public customer API may be intentional.
- **Not a finding when:** the service is intended to be public and enforces the required application authorization, or the route is restricted to a private network.
- **Fix:** make internal routes private or enforce the required identity and access policy before forwarding requests.

### infrastructure.storage.public-access
- **Area:** data-exposure
- **Severity guide:** high when a bucket or storage endpoint containing non-public data can be read or written anonymously.
- **Look for:** ACLs, bucket public-access blocks, bucket policies, and the principals allowed to read or write objects.
- **Not a finding when:** the data is intentionally public and the object set is reviewed for publication.
- **Fix:** block public access and grant only the application principals that need the objects.

### infrastructure.iam.wildcard-action
- **Area:** access-control
- **Severity guide:** high when a deployed role grants all actions or broad resource access.
- **Look for:** effective permissions after combining inline policies, attached policies, conditions, trust policies, and resource policies. A narrow-looking resource ARN does not make `Action: "*"` least privilege.
- **Not a finding when:** a wildcard is constrained by a verified permission boundary and the resulting actions are required for the workload.
- **Fix:** enumerate only the actions and resources the workload needs.

### infrastructure.secrets.plaintext
- **Area:** secrets
- **Severity guide:** high when a real credential is stored directly in a repository-managed deployment file or image layer.
- **Look for:** Compose environment literals, Kubernetes `stringData`, Terraform secret values, build arguments, and image history. Determine whether a value is a clearly fake fixture token or a credential used by a deployed service.
- **Not a finding when:** the workload reads a secret from an approved runtime secret store and the value is not committed to configuration.
- **Fix:** inject secrets at runtime from a secret manager and rotate any credential that was committed.

### infrastructure.retention.business-rule
- **Area:** data-exposure
- **Severity guide:** high when deployed retention settings violate a stated audit, legal, or recovery requirement.
- **Look for:** retention values alongside the application's documented retention needs and any lifecycle policies that delete logs, backups, or records.
- **Not a finding when:** the configured retention meets the required period and deletion is expected.
- **Fix:** align lifecycle and retention configuration with the required recovery and audit period.

## Semgrep

Rules in `checks/semgrep/` flag recognizable configuration patterns. They do not determine whether an endpoint is intended to be public, whether an overlay is deployed, or whether a retention period meets a business requirement. Verify those facts before confirming a finding. A loopback-bound local Compose override is not evidence that the production service is private.
