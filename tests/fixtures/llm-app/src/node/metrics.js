const router = require("express").Router();
const { anthropic, db, MODEL } = require("./clients");

const QUERIES = {
  orders: "SELECT count(*) FROM orders WHERE created_at > now() - make_interval(days => $1)",
  tickets: "SELECT count(*) FROM tickets WHERE created_at > now() - make_interval(days => $1)",
};

router.post("/", async (req, res) => {
  const reply = await anthropic.messages.create({
    model: MODEL,
    max_tokens: 100,
    system: 'Reply with JSON: {"name": "orders" or "tickets", "days": number}',
    messages: [{ role: "user", content: String(req.body.question) }],
  });
  const choice = JSON.parse(reply.content[0].text);
  if (!Object.hasOwn(QUERIES, choice.name)) return res.status(422).json({ error: "try another question" });
  const { rows } = await db.query(QUERIES[choice.name], [Number(choice.days)]);
  res.json({ count: rows[0].count });
});

module.exports = router;
