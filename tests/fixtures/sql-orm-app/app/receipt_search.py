from sqlalchemy import text


def receipts_for_customer(connection, customer_id):
    statement = text(f"SELECT * FROM receipts WHERE customer_id = {customer_id}")
    return connection.execute(statement)
