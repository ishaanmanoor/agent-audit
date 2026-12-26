const { db } = require("../clients");

async function getOrder(input) {
  const { rows } = await db.query("SELECT id, status, address, items FROM orders WHERE id = $1", [input.order_id]);
  return rows[0] || { error: "no such order" };
}

module.exports = { getOrder };
