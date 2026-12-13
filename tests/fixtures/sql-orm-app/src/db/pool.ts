export const poolOptions = {
  user: process.env.DATABASE_ROLE,
  connectionString: process.env.DATABASE_URL,
  sslmode: "verify-full"
};
