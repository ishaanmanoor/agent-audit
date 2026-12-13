export async function archiveWorkspace(_parent, args, context) {
  return context.db.workspace.update({
    where: { id: args.id, tenantId: context.viewer.tenantId },
    data: { archivedAt: new Date() },
  });
}
