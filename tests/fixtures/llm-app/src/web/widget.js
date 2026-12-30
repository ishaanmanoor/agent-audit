import OpenAI from "openai";

const client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_KEY, dangerouslyAllowBrowser: true });

export function start(root) {
  const form = root.querySelector("form");
  const log = root.querySelector(".log");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const reply = await client.chat.completions.create({
      model: "gpt-5-mini",
      messages: [{ role: "user", content: `${document.title}\n${form.question.value}` }],
    });
    log.innerHTML = reply.choices[0].message.content;
  });
}
