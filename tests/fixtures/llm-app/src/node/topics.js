const router = require("express").Router();
const { anthropic, MODEL } = require("./clients");

const PAGES = new Map([["billing", "/docs/billing"], ["shipping", "/docs/shipping"], ["returns", "/docs/returns"]]);

router.get("/", async (req, res) => {
  const reply = await anthropic.messages.create({
    model: MODEL,
    max_tokens: 10,
    system: "Reply with one word: billing, shipping or returns.",
    messages: [{ role: "user", content: String(req.query.q) }],
  });
  const topic = reply.content[0].text.trim();
  const page = PAGES.has(topic) ? topic : "contact";
  res.json({ page });
});

module.exports = router;
