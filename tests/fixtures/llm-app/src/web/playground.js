import OpenAI from "openai";

export function start(root) {
  const form = root.querySelector("form");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const client = new OpenAI({ apiKey: form.key.value, dangerouslyAllowBrowser: true });
    const reply = await client.chat.completions.create({
      model: "gpt-5-mini",
      messages: [{ role: "user", content: form.question.value }],
    });
    root.querySelector(".log").textContent = reply.choices[0].message.content;
  });
}
