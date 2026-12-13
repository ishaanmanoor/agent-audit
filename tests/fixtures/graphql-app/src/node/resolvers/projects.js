export async function project(_parent, args, context) {
  if (!context.viewer) throw new Error("Authentication required");
  return context.db.project.findFirst({
    where: { id: args.id, tenantId: context.viewer.tenantId },
  });
}
