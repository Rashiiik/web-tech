from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.mail import MailService, mail_service
from app.models import User
from app.repositories import user_repo
from app.security import decode_access_token

bearer = HTTPBearer(auto_error=False)


def get_mail_service() -> MailService:
    """Tests override this with a fake that stores sent emails."""
    return mail_service
