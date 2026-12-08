# ReportBox API — Student A (Auth + OAuth 2.0 + Test Orders)

FastAPI backend for the ReportBox lab task: email-OTP user registration/recovery, a minimal OAuth 2.0 server (`authorization_code`, `password`, and `refresh_token` grants + scopes), and test orders CRUD protected by JWT, roles, and scopes. Data lives in in-memory lists (`users`, `otps`, `tests`, `orders`, `refresh_tokens`, `oauth_clients`, `auth_codes`), so a restart clears everything.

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
- Seeded OAuth client: `reportbox-web` (`redirect_uris`: `http://localhost:3000/callback`, `http://localhost:8000/oauth/callback-demo`).

## Tests

```powershell
pytest
```

The tests swap `MailService` for a fake that keeps sent emails in a list, reset all arrays before each test, and fake the clock (`otp.now` and `security.now`) for OTP expiry, resend cooldown, token expiry, and auth code expiry tests.

## How OAuth 2.0 works here (quick explanation)

OAuth 2.0 is a **convention for authorization** — deciding what a token is allowed to do (via `scope`: `orders:read` and `orders:write`) using standard endpoints and response fields:

1. **Authorization Code flow (classic web/app flow):**
   - Client sends the user to `GET /oauth/authorize` with `client_id`, `redirect_uri`, `response_type=code`, and `scope`.
   - User signs in and clicks **Approve** (`POST /oauth/authorize`), which redirects back to `redirect_uri` with a short-lived, single-use `code`.
   - Client exchanges that `code` at `POST /oauth/token` (`grant_type=authorization_code`) for `{ access_token, refresh_token, token_type: "Bearer", expires_in, scope }`.
2. **Password flow (direct login via OAuth endpoint):**
   - Client posts `grant_type=password`, `username`, `password`, and optional `scope` to `POST /oauth/token` and receives the same standard OAuth token response.
3. **Refreshing & revoking:**
   - When the short-lived `access_token` (15 min JWT) expires, client sends `grant_type=refresh_token` to `POST /oauth/token` to get a new pair (the old refresh token is marked revoked).
   - `POST /oauth/revoke` marks a refresh token revoked so it cannot be reused.
4. **Using the token:**
   - Protected `/orders` routes check `Authorization: Bearer <access_token>`, the user's role (`patient` / `admin`), and the token's `scope` (`orders:read` / `orders:write`).

## Endpoints

| Method | Path | Access | Notes |
| --- | --- | --- | --- |
| POST | /auth/register | – | creates an unverified user, emails a `VERIFY_EMAIL` OTP |
| POST | /auth/verify-email | – | `{email, otp}` |
| POST | /auth/resend-otp | – | once per 60 s |
| POST | /auth/login | – | 403 if not verified; returns `accessToken` + `refreshToken` |
| POST | /auth/forgot-password | – | same reply whether or not the email exists |
| POST | /auth/reset-password | – | `{email, otp, newPassword}`; revokes user refresh tokens |
| PATCH | /auth/change-password | JWT | `{currentPassword, newPassword}`; revokes user refresh tokens |
| GET | /oauth/authorize | – | validates client, redirect URI, scope; renders sign-in & consent form |
| POST | /oauth/authorize | – | authenticates user, handles approve/deny consent, redirects with `code` |
| POST | /oauth/token | – | `authorization_code`, `password`, and `refresh_token` grants |
| POST | /oauth/revoke | – | revokes a refresh token |
| GET | /oauth/callback-demo | – | helper endpoint displaying `code`, `state`, `error` for local testing |
| POST | /orders | patient (`orders:write`) | `{testIds, slot}`; 400 on unknown test; status `booked` |
| GET | /orders | patient / admin (`orders:read`) | patients see their own, admins see all |
| GET | /orders/{id} | owner / admin (`orders:read`) | 403 for someone else's order |
| PATCH | /orders/{id} | owner (`orders:write`) | change tests or slot; 409 unless `booked` |
| DELETE | /orders/{id} | owner (`orders:write`) | cancel; 409 unless `booked` |

## Layout

```
app/
  main.py              app + router wiring
  core/
    config.py          settings from .env
    errors.py          global exception handlers
    security.py        bcrypt + JWT access tokens + SHA-256 hashing
    deps.py            JWT, role, and OAuth scope guards
  db/
    store.py           in-memory arrays + clear()
    seed.py            seeded admin + tests + default OAuth client (reportbox-web)
  auth/
    models.py          User, Otp, RefreshToken
    schemas.py         RegisterIn, LoginIn, ResetPasswordIn, ...
    repository.py      UserRepository, OtpRepository, RefreshTokenRepository
    otp.py             OtpService.generate / verify
    tokens.py          issue_token_pair, refresh_token_pair, revoke_refresh_token
    mail.py            MailService.send_otp
    router.py          /auth/*
  oauth/
    models.py          OAuthClient, AuthorizationCode
    repository.py      OAuthClientRepository, AuthorizationCodeRepository
    router.py          /oauth/*
  orders/
    models.py          LabTest, Order
    schemas.py         OrderCreate, OrderUpdate
    repository.py      OrderRepository
    catalogue.py       TestsService.find_by_id stub with 3 seeded tests
    router.py          /orders/*
tests/                 pytest integration tests (auth, oauth, orders)
postman/               collection (Auth, OAuth 2.0, Orders) and local environment
```

## Postman

Import both files from `postman/`, select the *ReportBox Local* environment, and run the **Auth** folder first after every restart. Paste the OTP from Mailpit into the `otp` variable before verifying/resetting. **Login** (or **OAuth Password Login** / **Exchange Code for Tokens**) saves `token` and `refreshToken` automatically.
