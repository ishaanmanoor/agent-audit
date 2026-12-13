class WorkspaceStore:
    def fetch_for_tenant(self, workspace_id, tenant_id):
        return {"id": workspace_id, "title": "Operations", "tenant_id": tenant_id}


workspace_store = WorkspaceStore()
