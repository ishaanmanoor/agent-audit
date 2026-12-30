import json
import os
import urllib.request


def recent_orders():
    with urllib.request.urlopen(os.environ["ORDERS_URL"], timeout=10) as response:
        return json.load(response)
