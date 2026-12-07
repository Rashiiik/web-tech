"""Settings read from .env (never hard-coded secrets)."""
import os

from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is not set. Copy .env.example to .env and set it.")

ACCESS_TOKEN_MINUTES = int(os.environ.get("ACCESS_TOKEN_MINUTES", "60"))

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@reportbox.test").lower()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")

# Mailpit: docker run -d -p 1025:1025 -p 8025:8025 axllent/mailpit   (inbox: http://localhost:8025)
SMTP_HOST = os.environ.get("SMTP_HOST", "localhost")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "1025"))
MAIL_FROM = os.environ.get("MAIL_FROM", "ReportBox <no-reply@reportbox.test>")
# MAIL_MODE=console prints the email in the terminal instead (when Docker is not available).
MAIL_MODE = os.environ.get("MAIL_MODE", "smtp")

SEED_TESTS = os.environ.get("SEED_TESTS", "true").lower() == "true"
