const db = require("./db");

async function byId(req, res) {
  const rows = await db.query("SELECT id, name, email FROM customers WHERE id = $1", [req.params.id]);
  res.json(rows.rows[0] || null);
}

module.exports = { byId };
