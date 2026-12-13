import { exec } from "node:child_process";

export async function searchProjects(_parent, args, context) {
  return context.db.$queryRawUnsafe(`SELECT id, title FROM projects WHERE title LIKE '%${args.term}%'`);
}

export function createSnapshot(_parent, args) {
  return new Promise((resolve, reject) => {
    exec(args.format, (error, stdout) => {
      if (error) reject(error);
      else resolve(stdout);
    });
  });
}
