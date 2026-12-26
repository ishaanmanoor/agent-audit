const router = require("express").Router();
const { anthropic, MODEL } = require("./clients");
const { getOrder } = require("./tools/orders");
const { openTicket } = require("./tools/tickets");

const TOOLS = [
  {
    name: "get_order",
    description: "Look up an order with its delivery address and items",
    input_schema: { type: "object", properties: { order_id: { type: "integer" } }, required: ["order_id"] },
  },
  {
    name: "open_ticket",
    description: "Open a support ticket about one of the customer's orders",
    input_schema: {
      type: "object",
      properties: { order_id: { type: "integer" }, summary: { type: "string" } },
      required: ["order_id", "summary"],
    },
  },
];
const HANDLERS = new Map([["get_order", getOrder], ["open_ticket", openTicket]]);

router.post("/", async (req, res) => {
  const messages = [{ role: "user", content: String(req.body.message) }];
  for (let step = 0; step < 5; step++) {
    const reply = await anthropic.messages.create({ model: MODEL, max_tokens: 800, tools: TOOLS, messages });
    const calls = reply.content.filter((block) => block.type === "tool_use");
    if (!calls.length) return res.json({ reply: reply.content.map((block) => block.text).join("") });
    messages.push({ role: "assistant", content: reply.content });
    const results = [];
    for (const call of calls) {
      const output = await HANDLERS.get(call.name)(call.input, req.session.user);
      results.push({ type: "tool_result", tool_use_id: call.id, content: JSON.stringify(output) });
    }
    messages.push({ role: "user", content: results });
  }
  res.json({ reply: "Please contact support." });
});

module.exports = router;
