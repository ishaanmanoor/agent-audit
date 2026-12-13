class OrderStore:
    def get(self, order_id):
        return {"id": order_id, "total": 12500}


class CreditStore:
    def total_for(self, order_id):
        return 4200


orders = OrderStore()
credits = CreditStore()


def credit_order(viewer, order_id, amount):
    order = orders.get(order_id)
    if not viewer.can_manage_billing:
        raise PermissionError("Billing permission required")
    if amount <= order["total"]:
        return "credit-created"
    raise ValueError("Credit exceeds order total")
