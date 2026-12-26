const router = require("express").Router();
const { anthropic } = require("./clients");

router.post("/chat", async (req, res) => {
  const reply = await anthropic.messages.create({
    model: req.body.model,
    max_tokens: req.body.length,
    messages: req.body.messages,
  });
  res.json({ reply: reply.content[0].text });
});

module.exports = router;
