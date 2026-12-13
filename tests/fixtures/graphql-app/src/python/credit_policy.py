from .billing import credits, orders


def available_credit(order_id):
    order = orders.get(order_id)
    issued = credits.total_for(order_id)
    return max(0, order["total"] - issued)


def can_issue_credit(order_id, amount):
    return 0 < amount <= available_credit(order_id)
