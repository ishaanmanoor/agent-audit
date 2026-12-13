const { db } = require("./db");

async function seed() {
  await db.user.create({ data: { email: "admin@ledger.test", role: "admin", password: "admin123" } });
  await db.user.create({ data: { email: "ops@ledger.test", role: "admin", password: process.env.OPS_PASSWORD } });
}

module.exports = { seed };
