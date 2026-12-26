const router = require("express").Router();
const { anthropic, MODEL } = require("./clients");

router.get("/", async (req, res) => {
  const reply = await anthropic.messages.create({
    model: MODEL,
    max_tokens: 60,
    system: "Reply with the URL of the page that best answers the question.",
    messages: [{ role: "user", content: String(req.query.q) }],
  });
  res.redirect(reply.content[0].text.trim());
});

module.exports = router;
