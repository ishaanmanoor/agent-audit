const db = require("./db");

async function findOrder(req, res) {
  const id = req.query.id;
  const rows = await db.query("SELECT * FROM orders WHERE id = '" + id + "'");
  res.json(rows);
}

function readInvoice(req, res) {
  const name = req.params.name;
  res.sendFile("/srv/invoices/" + name);
}

module.exports = { findOrder, readInvoice };
