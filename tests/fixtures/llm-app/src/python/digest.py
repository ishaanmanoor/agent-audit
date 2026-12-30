from llm import MODEL, client


def summarize(body):
    reply = client.messages.create(
        model=MODEL,
        max_tokens=300,
        system="Summarize the email for a support agent in two sentences.",
        messages=[{"role": "user", "content": body[:20000]}],
    )
    return reply.content[0].text
