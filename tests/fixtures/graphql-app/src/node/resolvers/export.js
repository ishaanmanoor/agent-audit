import { execFile } from "node:child_process";

export async function exportWorkspace(_parent, args, context) {
  if (!context.viewer) throw new Error("Authentication required");
  const workspace = await context.db.workspace.findFirst({
    where: { id: args.id, tenantId: context.viewer.tenantId },
  });
  if (!workspace) throw new Error("Workspace not found");
  return new Promise((resolve, reject) => {
    execFile("tar", ["-cf", context.exportPath(workspace.id), "-C", context.workspacePath(workspace.id), "."], (error) => {
      if (error) reject(error);
      else resolve("queued");
    });
  });
}
