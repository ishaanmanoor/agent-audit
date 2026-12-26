const { db } = require("../clients");

async function openTicket(input, user) {
  const { rows } = await db.query(
    "INSERT INTO tickets (order_id, summary) SELECT id, $2 FROM orders WHERE id = $1 AND customer_id = $3 RETURNING id",
    [input.order_id, String(input.summary).slice(0, 500), user.id],
  );
  return rows[0] || { error: "no such order" };
}

module.exports = { openTicket };
