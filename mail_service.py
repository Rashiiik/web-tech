"""MailService.send_otp(email, code): sends the code by SMTP (Mailpit locally).
In the tests it is replaced by a fake that keeps the emails in a list."""
import smtplib
from email.message import EmailMessage

from fastapi import HTTPException, status

from config import MAIL_FROM, MAIL_MODE, SMTP_HOST, SMTP_PORT


class MailService:
    def send_otp(self, email: str, code: str, purpose: str = "VERIFY_EMAIL") -> None:
        msg = EmailMessage()
        msg["From"] = MAIL_FROM
        msg["To"] = email
        msg["Subject"] = (
            "ReportBox password reset code" if purpose == "RESET_PASSWORD" else "Verify your ReportBox email"
        )
        msg.set_content(
            f"Your ReportBox code is {code}. It expires in 10 minutes. "
            "If you did not ask for it, ignore this email."
        )

        if MAIL_MODE == "console":  # no Docker: print it in the terminal
            print(f"\n----- EMAIL to {email} -----\n{msg['Subject']}\n{msg.get_content()}\n")
            return
        try:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=5) as smtp:
                smtp.send_message(msg)
        except OSError as err:
            print(f"Could not send email: {err}")
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "Could not send the email. Is Mailpit running? (or set MAIL_MODE=console)",
            )


mail_service = MailService()


def get_mail_service() -> MailService:
    """A dependency, so tests can swap in a fake with app.dependency_overrides."""
    return mail_service
