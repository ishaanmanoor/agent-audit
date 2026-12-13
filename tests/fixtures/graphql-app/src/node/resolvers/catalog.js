export async function projectCount(_parent, args, context) {
  const rows = await context.db.$queryRaw`SELECT COUNT(*) AS count FROM projects WHERE title LIKE ${"%" + args.term + "%"}`;
  return Number(rows[0].count);
}
