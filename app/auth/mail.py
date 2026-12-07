import smtplib
from email.message import EmailMessage

from app.core import config


class MailService:
    """Sends OTP emails over SMTP (Mailpit locally, or Gmail / Ethereal with login)."""

    def send_otp(self, email: str, code: str) -> None:
        msg = EmailMessage()
        msg["From"] = config.MAIL_FROM
        msg["To"] = email
        msg["Subject"] = "Your ReportBox code"
        msg.set_content(f"Your ReportBox code is {code}. It expires in 10 minutes.")
        try:
            with smtplib.SMTP(config.MAIL_HOST, config.MAIL_PORT, timeout=10) as smtp:
                if config.MAIL_STARTTLS:
                    smtp.starttls()
                if config.MAIL_USER:
                    smtp.login(config.MAIL_USER, config.MAIL_PASSWORD)
                smtp.send_message(msg)
        except OSError as err:  # includes smtplib errors
            # Mail failed: print the code so local testing still works.
            print(f"[mail] could not send ({err}); OTP for {email} is {code}")


mail_service = MailService()
