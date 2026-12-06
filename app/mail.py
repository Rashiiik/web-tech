import smtplib
from email.message import EmailMessage

from app import config


class MailService:
    """Sends OTP emails over SMTP (Mailpit locally)."""

    def send_otp(self, email: str, code: str) -> None:
        msg = EmailMessage()
        msg["From"] = config.MAIL_FROM
        msg["To"] = email
        msg["Subject"] = "Your ReportBox code"
        msg.set_content(f"Your ReportBox code is {code}. It expires in 10 minutes.")
        try:
            with smtplib.SMTP(config.MAIL_HOST, config.MAIL_PORT, timeout=5) as smtp:
                smtp.send_message(msg)
        except OSError:
            # No mail server running: print the code so local testing still works.
            print(f"[mail] could not reach SMTP; OTP for {email} is {code}")


mail_service = MailService()
