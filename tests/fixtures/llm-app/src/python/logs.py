import subprocess

from llm import MODEL, client


def search(question):
    reply = client.messages.create(
        model=MODEL,
        max_tokens=200,
        system="Reply with one grep command over /var/log/desk that answers the question.",
        messages=[{"role": "user", "content": question}],
    )
    command = reply.content[0].text
    done = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=20)
    return done.stdout


def tail(question):
    reply = client.messages.create(
        model=MODEL,
        max_tokens=10,
        system="Reply with how many recent log lines are needed, as a number.",
        messages=[{"role": "user", "content": question}],
    )
    count = min(int(reply.content[0].text), 500)
    done = subprocess.run(["tail", "-n", str(count), "/var/log/desk/app.log"], capture_output=True, text=True, timeout=20)
    return done.stdout
