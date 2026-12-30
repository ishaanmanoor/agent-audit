const router = require("express").Router();
const { anthropic, db, MODEL } = require("./clients");
const { recall, remember } = require("./plan_notes");

const answers = new Map();

async function ask(system, question) {
  const reply = await anthropic.messages.create({
    model: MODEL,
    max_tokens: 400,
    system,
    messages: [{ role: "user", content: question }],
  });
  return reply.content[0].text;
}

router.post("/ask", async (req, res) => {
  const question = String(req.body.question).trim().toLowerCase();
  if (!answers.has(question)) {
    const { rows } = await db.query("SELECT * FROM invoices WHERE customer_id = $1", [req.session.user.id]);
    answers.set(question, await ask(`Answer from these invoices: ${JSON.stringify(rows)}`, question));
  }
  res.json({ answer: answers.get(question) });
});

router.post("/plan", async (req, res) => {
  const question = String(req.body.question).trim().toLowerCase();
  let answer = recall(req.session.user.id, question);
  if (!answer) {
    const { rows } = await db.query("SELECT * FROM plans WHERE customer_id = $1", [req.session.user.id]);
    answer = await ask(`Answer from this plan: ${JSON.stringify(rows)}`, question);
    remember(req.session.user.id, question, answer);
  }
  res.json({ answer });
});

module.exports = router;
