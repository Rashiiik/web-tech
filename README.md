# ReportBox API — Auth + Test Catalogue

FastAPI backend for the ReportBox lab task: the full email-OTP auth flow and the test catalogue CRUD,
protected by JWT and roles, with an OAuth 2.0 token endpoint built on the `oauthlib` library.
Data lives in in-memory lists (`users`, `otps`, `tests`, refresh tokens),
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
| POST | /oauth/token | client_id | OAuth 2.0: `grant_type=password` or `grant_type=refresh_token` (form body) |
| POST | /oauth/revoke | client_id | OAuth 2.0 revocation: refresh token (whole chain) or access token |
| POST | /auth/login | – | simple JSON login; 403 if not verified; returns `accessToken` |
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

## OAuth 2.0 (oauthlib)

Login also follows the OAuth 2.0 standard (RFC 6749). The protocol is handled by
[oauthlib](https://oauthlib.readthedocs.io), the Python equivalent of `express-oauth-server`: it reads
the form body, checks the grant, builds the response and the standard errors. `oauth_server.py` only
supplies the "model" oauthlib calls (`ReportBoxValidator`: find the client, check the password, store
refresh tokens). `oauth_router.py` hands each request to oauthlib.

```
POST /oauth/token   (application/x-www-form-urlencoded)
grant_type=password&client_id=reportbox-postman&username=rahim@example.com&password=Patient@123

200  {"access_token": "eyJ...", "token_type": "Bearer", "expires_in": 900,
      "refresh_token": "Xk3...", "scope": "api"}
400  {"error": "invalid_grant", "error_description": "Invalid credentials given."}
```

- **Clients:** `reportbox-postman` and `reportbox-docs` (public, no secret).
- **Access token:** the same JWT the rest of the API accepts, valid 15 minutes.
- **Refresh token:** random, stored only as a hash, valid 7 days. Each refresh returns a new pair and
  retires the old refresh token. If a retired token is used again, the whole chain is revoked
  (slide 14). Logout, password change and reset also make refresh tokens stop working.
- **Unverified users** get `invalid_grant`, like a wrong password.
- **/docs:** click *Authorize*, enter the email as username and the password (client_id is
  pre-filled), and every protected route can be tried from the browser.
- oauthlib only allows `https://`. `OAUTH_ALLOW_HTTP=true` (the default) allows `http://` for
  localhost; set it to `false` in production behind HTTPS.
- Slide 26 notes the password grant is for first-party apps. For third-party apps the authorization
  code flow with PKCE is the recommended one.

## Why JWT and not sessions

This is an API that a separate client (Postman, a mobile app, the orders service) calls, so a
self-contained token fits better than a server-side session: any server with the key can verify it
and no session store is needed. The token holds only `sub`, `role` and a version number; the server
fixes the algorithm (HS256) and checks the signature, `exp`, `iss` and `aud`. Tokens are sent in the
`Authorization` header, not a cookie, so CSRF does not apply. The usual JWT weakness is that a token
can't be revoked before it expires, so each user has a `token_version`: logout and password changes
bump it and every older token gets 401. Access tokens are short (15 minutes); the OAuth refresh token
gets a new one without the password.

## Layout

```
main.py            app + routers, seeds the admin and sample tests
config.py          settings from .env
clock.py           now(); tests replace it to fake the clock
repositories.py    UsersRepository, OtpRepository, TestsRepository, RefreshTokensRepository (in-memory lists)
security.py        argon2 + JWT, JWT guard (get_current_user), roles guard (require_role), revoke_tokens
mail_service.py    MailService.send_otp
otp_service.py     OtpService.generate / verify
schemas.py         request bodies
auth_router.py     the 7 /auth endpoints + logout
oauth_server.py    oauthlib server + ReportBoxValidator (the model: clients, users, refresh tokens)
oauth_router.py    POST /oauth/token and /oauth/revoke
tests_service.py   TestsService: create, list, find_by_id, update, delete
tests_router.py    the /tests endpoints
users_router.py    /auth/me and /users, with the ownership rule
tests/             pytest integration tests (auth, catalogue, access, oauth)
postman/           collection (Auth, Tests, OAuth 2.0 folders) and local environment
```

## Postman

Import both files from `postman/`, select the *ReportBox Local* environment, and run the Auth folder
first after every restart. Paste the OTP from Mailpit into the `otp` variable before the verify
request, and the reset code into `resetOtp` before the reset request. Login saves `token`
automatically. The Tests folder runs as the patient first, then logs in as the seeded admin for
create, update and delete.

The *OAuth 2.0 (oauthlib)* folder logs in as the admin with `grant_type=password`, calls the API with
that token, refreshes, shows that replaying an old refresh token revokes the chain, and revokes a token.
`clientId` is set in the environment.
