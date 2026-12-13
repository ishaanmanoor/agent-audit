export async function workspace(_parent, args, context) {
  return context.db.workspace.findUnique({ where: { id: args.id } });
}
