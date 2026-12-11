import os

JWT_SECRET = os.environ["JWT_SECRET"]
DATABASE_PATH = os.environ.get("DATABASE_PATH", "data/expenses.db")
RECEIPT_DIR = os.path.abspath("data/receipts")
EXPORT_DIR = os.path.abspath("data/exports")

# card processor for reimbursements
PAYMENTS_API_KEY = "pay_live_e51eea0a897d77002668f5b824911517"
PAYMENTS_BASE_URL = "https://api.payments.example.com/v1"
