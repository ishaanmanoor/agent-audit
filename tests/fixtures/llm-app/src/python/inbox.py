import os
import smtplib
from email.message import EmailMessage

from customers import recent_orders
from llm import MODEL, client

SEND = {
    "name": "send_email",
    "description": "Send an email from the support address",
    "input_schema": {
        "type": "object",
        "properties": {"to": {"type": "string"}, "text": {"type": "string"}},
        "required": ["to", "text"],
    },
}


def deliver(to, text):
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = "support@example.com", to, "Your request"
    message.set_content(text)
    with smtplib.SMTP(os.environ["SMTP_HOST"]) as smtp:
        smtp.send_message(message)


def handle(sender, body):
    reply = client.messages.create(
        model=MODEL,
        max_tokens=800,
        system=f"Resolve this support email.\nOpen orders: {recent_orders()}\nEmail from {sender}:\n{body}",
        tools=[SEND],
        messages=[{"role": "user", "content": "Handle the email."}],
    )
    for block in reply.content:
        if block.type == "tool_use":
            deliver(block.input["to"], block.input["text"])
    return "handled"
