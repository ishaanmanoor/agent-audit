# Northstar deployment files

The production Compose stack uses `compose.yaml` and `compose.jobs.yaml`. Local runs use `compose.yaml` with `compose.dev.yaml`. Kubernetes resources under `clusters/prod` are applied by the release pipeline. Terraform files in `terraform` define the cloud resources for the service.
