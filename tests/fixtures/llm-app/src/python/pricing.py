import json

from llm import MODEL, client


def quote(message):
    reply = client.messages.create(
        model=MODEL,
        max_tokens=100,
        system="Turn the request into a Python arithmetic expression for the total price.",
        messages=[{"role": "user", "content": message}],
    )
    return eval(reply.content[0].text)


def discount(message):
    reply = client.messages.create(
        model=MODEL,
        max_tokens=50,
        system='Reply with JSON: {"percent": number}',
        messages=[{"role": "user", "content": message}],
    )
    return max(0, min(10, int(json.loads(reply.content[0].text)["percent"])))
