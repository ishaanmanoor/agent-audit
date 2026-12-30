const router = require("express").Router();
const { anthropic, db, MODEL } = require("./clients");

router.post("/", async (req, res) => {
  const reply = await anthropic.messages.create({
    model: MODEL,
    max_tokens: 500,
    system: "Write one PostgreSQL SELECT statement for the tables orders and tickets. Reply with SQL only.",
    messages: [{ role: "user", content: String(req.body.question) }],
  });
  const statement = reply.content[0].text.trim();
  const { rows } = await db.query(statement);
  res.json({ rows });
});

module.exports = router;
