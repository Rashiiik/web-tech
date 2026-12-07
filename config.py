"""Settings read from .env (never hard-coded secrets)."""
import os

from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is not set. Copy .env.example to .env and set it.")

# Short-lived access token; the OAuth refresh token gets a new one without a password.
ACCESS_TOKEN_MINUTES = int(os.environ.get("ACCESS_TOKEN_MINUTES", "15"))
REFRESH_TOKEN_DAYS = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
# oauthlib only accepts https:// unless this is true. Keep true for localhost, false in production.
OAUTH_ALLOW_HTTP = os.environ.get("OAUTH_ALLOW_HTTP", "true").lower() == "true"

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@reportbox.test").lower()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")

# Mailpit: docker run -d -p 1025:1025 -p 8025:8025 axllent/mailpit   (inbox: http://localhost:8025)
SMTP_HOST = os.environ.get("SMTP_HOST", "localhost")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "1025"))
MAIL_FROM = os.environ.get("MAIL_FROM", "ReportBox <no-reply@reportbox.test>")
# MAIL_MODE=console prints the email in the terminal instead (when Docker is not available).
MAIL_MODE = os.environ.get("MAIL_MODE", "smtp")

SEED_TESTS = os.environ.get("SEED_TESTS", "true").lower() == "true"
