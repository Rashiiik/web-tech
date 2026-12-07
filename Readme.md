# ReportBox API — Student A (Auth + OAuth 2.0 / OIDC + Test Orders)

FastAPI backend for the ReportBox lab task: email-OTP auth with rotating refresh tokens (`HttpOnly` cookie + CSRF protection), an OAuth 2.0 (Authorization Code + PKCE) & OpenID Connect authorization/resource server, and test orders CRUD protected by JWT, roles, and scopes. Data lives in in-memory lists (`users`, `otps`, `tests`, `orders`, `refresh_tokens`, `oauth_clients`, `auth_codes`), so a restart clears everything.

## Run it

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
uvicorn app.main:app --reload
```

- API docs: http://localhost:8000/docs
- OIDC discovery: http://localhost:8000/.well-known/openid-configuration
- Emails go to Mailpit (`docker run -p 1025:1025 -p 8025:8025 axllent/mailpit`, inbox at
  http://localhost:8025). To send real emails instead, fill the Gmail block in `.env`
  (needs a Gmail App Password). If sending fails, the OTP is printed in the server console.
- Seeded admin: `admin@reportbox.com` / `admin123` (change in `.env`).
- Seeded public PKCE OAuth client: `reportbox-web` (`redirect_uris`: `http://localhost:3000/callback`, `http://localhost:8000/oauth/callback-demo`).

## Tests

```powershell
pytest
```

The tests swap `MailService` for a fake that keeps sent emails in a list, reset all arrays before
each test, and fake the clock (`otp.now` and `security.now`) for OTP expiry, resend cooldown, access/refresh token expiry, and auth code expiry tests.

## Endpoints

| Method | Path | Access | Notes |
| --- | --- | --- | --- |
| POST | /auth/register | – | creates an unverified user, emails a `VERIFY_EMAIL` OTP |
| POST | /auth/verify-email | – | `{email, otp}` |
| POST | /auth/resend-otp | – | once per 60 s |
| POST | /auth/login | – | 403 if not verified; returns `accessToken` + `csrfToken`, sets `HttpOnly` `refresh_token` cookie |
| POST | /auth/refresh | refresh cookie + `X-CSRF-Token` | rotates refresh token; revokes entire chain on reuse |
| POST | /auth/logout | refresh cookie + `X-CSRF-Token` | revokes refresh chain and clears session cookies |
| POST | /auth/forgot-password | – | same reply whether or not the email exists |
| POST | /auth/reset-password | – | `{email, otp, newPassword}`; revokes all user refresh tokens |
| PATCH | /auth/change-password | JWT | `{currentPassword, newPassword}`; 401 if current is wrong; revokes all user refresh tokens |
| GET | /.well-known/openid-configuration | – | OIDC discovery metadata |
| GET | /oauth/authorize | – | validates client, redirect URI, scope, state, PKCE `S256`; renders sign-in & consent form |
| POST | /oauth/authorize | – | authenticates user, handles approve/deny consent, redirects with `code` + `state` |
| POST | /oauth/token | – | `authorization_code` (verifies PKCE `S256`) and `refresh_token` (rotates + detects reuse); issues `access_token`, `refresh_token`, and OIDC `id_token` |
| POST | /oauth/revoke | – | revokes refresh token chain |
| GET | /oauth/userinfo | Bearer (`openid`) | returns `sub` plus `profile` / `email` claims based on granted scopes |
| GET | /oauth/callback-demo | – | helper endpoint displaying `code`, `state`, `error` for local testing |
| POST | /oauth/clients | admin | register a new OAuth 2.0 public client |
| POST | /orders | patient (`orders:write`) | `{testIds, slot}`; 400 on unknown test; status `booked` |
| GET | /orders | patient / admin (`orders:read`) | patients see their own, admins see all |
| GET | /orders/{id} | owner / admin (`orders:read`) | 403 for someone else's order |
| PATCH | /orders/{id} | owner (`orders:write`) | change tests or slot; 409 unless `booked` |
| DELETE | /orders/{id} | owner (`orders:write`) | cancel; 409 unless `booked` |

## Security Notes

- **Access & refresh tokens:** Access tokens are short-lived JWTs (15 min default). First-party refresh tokens (7 days default) are stored as SHA-256 hashes, delivered in `HttpOnly; SameSite=Lax; Path=/auth` cookies, and guarded against CSRF via the `csrf_token` double-submit cookie + `X-CSRF-Token` header.
- **Rotation & reuse detection:** Every refresh retires the old token and issues a replacement in the same `family_id` chain. Presenting a retired refresh token revokes the entire chain immediately.
- **OAuth 2.0 + PKCE + OIDC:** Requires registered exact `redirect_uri`, `state`, and `S256` PKCE (`code_challenge` / `code_verifier`). Auth codes are single-use (60 s TTL); replaying a used code revokes its issued refresh family.
- **OTP & passwords:** 6-digit OTPs stored as SHA-256 hashes, valid 10 minutes, single use, blocked after 5 wrong tries. Passwords are hashed with bcrypt.

## Layout

```
app/
  main.py              app + router wiring
  core/
    config.py          settings from .env
    security.py        bcrypt + JWT (access & OIDC ID tokens) + PKCE S256 + hashing
    deps.py            JWT, role, and OAuth scope guards
  db/
    store.py           in-memory arrays + clear()
    seed.py            seeded admin + tests + default OAuth client (reportbox-web)
  auth/
    models.py          User, Otp, RefreshToken
    schemas.py         RegisterIn, LoginIn, ResetPasswordIn, ...
    repository.py      UserRepository, OtpRepository, RefreshTokenRepository
    otp.py             OtpService.generate / verify
    tokens.py          token pair issuance, refresh rotation, reuse detection
    mail.py            MailService.send_otp
    router.py          /auth/*
  oauth/
    models.py          OAuthClient, AuthorizationCode
    schemas.py         OAuthClientCreate
    repository.py      OAuthClientRepository, AuthorizationCodeRepository
    router.py          /oauth/* + /.well-known/openid-configuration
  orders/
    models.py          LabTest, Order
    schemas.py         OrderCreate, OrderUpdate
    repository.py      OrderRepository
    catalogue.py       TestsService.find_by_id stub with 3 seeded tests (replaced by Student B's catalogue)
    router.py          /orders/*
tests/                 pytest integration tests (auth, refresh, oauth/oidc, orders)
postman/               collection (Auth, OAuth 2.0 + PKCE + OIDC, Orders) and local environment
```

## Postman

Import both files from `postman/`, select the *ReportBox Local* environment, and run the Auth folder
first after every restart. Paste the OTP from Mailpit into the `otp` variable before the verify and
reset requests. Login saves `token` and `csrfToken` automatically, and the OAuth folder generates PKCE `codeVerifier`/`codeChallenge` and exchanges codes automatically via `/oauth/callback-demo`.
