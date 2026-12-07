# ReportBox API — Auth + Test Catalogue

FastAPI backend for the ReportBox lab task: the full email-OTP auth flow and the test catalogue CRUD,
protected by JWT and roles. Data lives in in-memory lists (`users`, `otps`, `tests`),
so a restart clears everything.

## Run it

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
uvicorn main:app --reload
```

- Set `SECRET_KEY` in `.env` first (`python -c "import secrets; print(secrets.token_hex(32))"`).
- API docs: http://localhost:8000/docs
- Emails go to Mailpit (`docker run -p 1025:1025 -p 8025:8025 axllent/mailpit`, inbox at
  http://localhost:8025). Without Mailpit, set `MAIL_MODE=console` in `.env` and the OTP is printed
  in the server console.
- Seeded admin: `admin@reportbox.test` / `admin123` (change in `.env`). Four sample tests are seeded too.

## Tests

```powershell
pytest
```

The tests swap `MailService` for a fake that keeps sent emails in a list, reset all arrays before
each test, and fake the clock for the OTP expiry and resend tests.

## Endpoints

| Method | Path | Access | Notes |
| --- | --- | --- | --- |
| POST | /auth/register | – | creates an unverified user, emails a `VERIFY_EMAIL` OTP |
| POST | /auth/verify-email | – | `{email, otp}` |
| POST | /auth/resend-otp | – | once per 60 s |
| POST | /auth/login | – | 403 if not verified; returns `accessToken` |
| POST | /auth/forgot-password | – | same reply whether or not the email exists |
| POST | /auth/reset-password | – | `{email, otp, newPassword}` |
| PATCH | /auth/change-password | JWT | `{currentPassword, newPassword}`; 401 if current is wrong; old tokens stop working |
| POST | /auth/logout | JWT | ends access: the old token gets 401 |
| GET | /auth/me | JWT | your own profile |
| GET | /users | admin | all users |
| GET | /users/{id} | owner / admin | ownership rule: 403 for someone else's profile |
| POST | /tests | admin | `{name, category, price, turnaroundHours, fasting}` |
| GET | /tests | verified user | `?category=&sort=price&page=&limit=` (sort also takes `-price`, `name`, `-name`) |
| GET | /tests/{id} | verified user | 404 if unknown |
| PATCH | /tests/{id} | admin | update any fields; 404 if unknown |
| DELETE | /tests/{id} | admin | 204; 404 if unknown |

OTP rules: 6 digits, stored as an argon2 hash, valid 10 minutes, single use, blocked after 5
wrong tries. Passwords are hashed with argon2id.

## Why JWT and not sessions

This is an API that a separate client (Postman, a mobile app, the orders service) calls, so a
self-contained token fits better than a server-side session: any server with the key can verify it
and no session store is needed. The token holds only `sub`, `role` and a version number; the server
fixes the algorithm (HS256) and checks the signature, `exp`, `iss` and `aud`. Tokens are sent in the
`Authorization` header, not a cookie, so CSRF does not apply. The usual JWT weakness is that a token
can't be revoked before it expires, so each user has a `token_version`: logout and password changes
bump it and every older token gets 401.

## Layout

```
main.py            app + routers, seeds the admin and sample tests
config.py          settings from .env
clock.py           now(); tests replace it to fake the clock
repositories.py    UsersRepository, OtpRepository, TestsRepository (in-memory lists)
security.py        argon2 + JWT, JWT guard (get_current_user), roles guard (require_role), revoke_tokens
mail_service.py    MailService.send_otp
otp_service.py     OtpService.generate / verify
schemas.py         request bodies
auth_router.py     the 7 /auth endpoints
tests_service.py   TestsService: create, list, find_by_id, update, delete
tests_router.py    the /tests endpoints
users_router.py    /auth/me and /users, with the ownership rule
tests/             pytest integration tests (auth, catalogue, access: expired token, logout, ownership)
postman/           collection (Auth + Tests folders) and local environment
```

## Postman

Import both files from `postman/`, select the *ReportBox Local* environment, and run the Auth folder
first after every restart. Paste the OTP from Mailpit into the `otp` variable before the verify
request, and the reset code into `resetOtp` before the reset request. Login saves `token`
automatically. The Tests folder runs as the patient first, then logs in as the seeded admin for
create, update and delete.
