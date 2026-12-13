import os

DEBUG = os.getenv("DEBUG", "true") == "true"
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")
VERIFY_TLS = os.getenv("VERIFY_TLS", "false") == "true"

REPORT_ORIGINS = os.environ["REPORT_ORIGINS"]
LOG_LEVEL = os.getenv("LOG_LEVEL", "info")

SESSION_COOKIE_SECURE = os.getenv("APP_ENV") == "production"
