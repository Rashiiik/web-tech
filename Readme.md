# ReportBox API — Student A (Auth + Test Orders)

FastAPI backend for the ReportBox lab task: the full email-OTP auth flow and the test orders CRUD,
protected by JWT and roles. Data lives in in-memory lists (`users`, `otps`, `tests`, `orders`),
so a restart clears everything.

## Run it

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
uvicorn app.main:app --reload
```

- API docs: http://localhost:8000/docs
- Emails go to Mailpit (`docker run -p 1025:1025 -p 8025:8025 axllent/mailpit`, inbox at
  http://localhost:8025). To send real emails instead, fill the Gmail block in `.env`
  (needs a Gmail App Password). If sending fails, the OTP is printed in the server console.
- Seeded admin: `admin@reportbox.com` / `admin123` (change in `.env`).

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
| PATCH | /auth/change-password | JWT | `{currentPassword, newPassword}`; 401 if current is wrong |
| POST | /orders | patient | `{testIds, slot}`; 400 on unknown test; status `booked` |
| GET | /orders | patient / admin | patients see their own, admins see all |
| GET | /orders/{id} | owner / admin | 403 for someone else's order |
| PATCH | /orders/{id} | owner | change tests or slot; 409 unless `booked` |
| DELETE | /orders/{id} | owner | cancel; 409 unless `booked` |

OTP rules: 6 digits, stored as a SHA-256 hash, valid 10 minutes, single use, blocked after 5
wrong tries. Passwords are hashed with bcrypt.

## Layout

```
app/
  main.py          app + routers
  config.py        settings from .env
  models.py        dataclasses: User, Otp, LabTest, Order
  store.py         the in-memory arrays
  repositories.py  UserRepository, OtpRepository, OrderRepository
  security.py      bcrypt + JWT
  mail.py          MailService.send_otp
  otp.py           OtpService.generate / verify
  deps.py          JWT guard (get_current_user) and roles guard (require_roles)
  catalogue.py     TestsService.find_by_id stub with 3 seeded tests (replaced by Student B's catalogue)
  seed.py          seeded admin + tests
  routers/auth.py, routers/orders.py
tests/             pytest integration tests
postman/           collection (Auth + Orders folders) and local environment
```

## Postman

Import both files from `postman/`, select the *ReportBox Local* environment, and run the Auth folder
first after every restart. Paste the OTP from Mailpit into the `otp` variable before the verify and
reset requests. Login saves `token` automatically.
