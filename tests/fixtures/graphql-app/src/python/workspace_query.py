from .workspace import workspace_store


def resolve_workspace(info, workspace_id):
    tenant_id = info.context["viewer"].tenant_id
    return workspace_store.fetch_for_tenant(workspace_id, tenant_id)
