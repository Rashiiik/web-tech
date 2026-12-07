# ReportBox API: auth flow + test catalogue (FastAPI)

This builds on the earlier `reportbox_auth` lab (same JWT setup: argon2, HS256 with `iss`/`aud`,
`get_current_user` → 401, `require_role` → 403, `SECRET_KEY` in `.env`). Storage is in-memory lists
(`users`, `otps`, `tests`), so a server restart clears all data.

| Lab part | What it covers | Where |
|---|---|---|
| Task 1: CRUD | Test catalogue: `POST/GET/GET {id}/PATCH/DELETE /tests` | `tests_router.py`, `tests_service.py` |
| Task 2: Auth | All 7 auth endpoints, OTP by email, JWT, roles | `auth_router.py`, `otp_service.py`, `mail_service.py`, `security.py` |
| Integration tests | All 12 auth tests + catalogue tests (pytest + TestClient) | `tests/` |
| Postman | Own collection with **Auth** and **Tests** folders | `postman/ReportBox-Auth-Catalogue.postman_collection.json` + `postman/ReportBox-local.postman_environment.json` |

## Files

| File | What it does |
|---|---|
| `main.py` | Creates the app, adds the two routers, seeds the admin and 4 sample tests at startup |
| `config.py` | Reads `.env` (secret, token lifetime, admin login, mail settings) |
| `repositories.py` | `UsersRepository`, `OtpRepository`, `TestsRepository`: one in-memory list each |
| `security.py` | argon2 hashing, JWT creation, `get_current_user` (JwtAuthGuard, 401), `require_role` (RolesGuard, 403) |
| `otp_service.py` | `OtpService` with `generate(user_id, purpose)` and `verify(user_id, code, purpose)`; purpose `VERIFY_EMAIL` or `RESET_PASSWORD` |
| `mail_service.py` | `MailService.send_otp(email, code)` over SMTP (Mailpit), or printed in the terminal |
| `schemas.py` | Pydantic request bodies (bad input → 422) |
| `auth_router.py` | The 7 `/auth` endpoints |
| `tests_service.py` / `tests_router.py` | Catalogue logic and its endpoints |
| `clock.py` | `now()` in one place, so tests can move time forward |

## Run it (Python 3.10+)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env        # Windows: copy .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"   # paste into SECRET_KEY

# Email: Mailpit with Docker, inbox at http://localhost:8025
docker run -d -p 1025:1025 -p 8025:8025 axllent/mailpit
# No Docker? put MAIL_MODE=console in .env: each email is printed in the uvicorn terminal.

uvicorn main:app --reload   # http://127.0.0.1:8000, docs at /docs
pytest                      # 19 integration tests, no Mailpit needed
```

Seeded at startup: admin `admin@reportbox.test` / `admin123` (verified, role `admin`) and four
catalogue tests (CBC, Lipid Profile, Fasting Blood Sugar, Dengue NS1).

## Endpoints

### Auth

| Method | Endpoint | Auth | Behaviour |
|---|---|---|---|
| POST | `/auth/register` | – | `{name?, email, password}` → 201, user has `isVerified: false`, a `VERIFY_EMAIL` OTP is emailed. Duplicate email → 409 |
| POST | `/auth/verify-email` | – | `{email, otp}` → sets `isVerified: true`. Wrong, expired or used code → 400 |
| POST | `/auth/resend-otp` | – | `{email}` → new code; at most once per 60 s, otherwise 429 |
| POST | `/auth/login` | – | `{email, password}` → `{accessToken, tokenType, user}`. Wrong password → 401, not verified → 403 |
| POST | `/auth/forgot-password` | – | `{email}` → emails a `RESET_PASSWORD` OTP; same 200 message whether or not the email exists |
| POST | `/auth/reset-password` | – | `{email, otp, newPassword}`; no login needed |
| PATCH | `/auth/change-password` | JWT | `{currentPassword, newPassword}`; 401 without a token or with a wrong current password |

**Rules:** the OTP is 6 digits, expires after 10 minutes, and is stored only as an argon2 hash. It
works once. After 5 wrong attempts the code is blocked: the 6th attempt gets 429, even with the
right code, and the user must ask for a new one. Sending a new code cancels the old one. Passwords
are hashed with argon2.

### Test catalogue

| Method | Endpoint | Access | Behaviour |
|---|---|---|---|
| POST | `/tests` | Admin | Create: `name, category, price, turnaroundHours, fasting {required, hours?, instructions?}` → 201 |
| GET | `/tests` | Verified user | `?category=&sort=price&page=&limit=` (sort also takes `-price`, `name`, `-name`; limit ≤ 100). Returns `{data, meta: {total, page, limit, totalPages}}` |
| GET | `/tests/{id}` | Verified user | One test; 404 if unknown |
| PATCH | `/tests/{id}` | Admin | Update any fields; 404 if unknown |
| DELETE | `/tests/{id}` | Admin | 204; 404 if unknown |

No token → 401. Patient on an admin route → 403. A bad body or query → 422 (FastAPI's validation status).

**For the orders feature:** `tests_service.find_by_id(test_id)` returns the test or raises a 404
`HTTPException`. In the orders code, catch it and raise 400 for "unknown test ID in an order".
Protect order routes with the same `Depends(get_current_user)` / `Depends(require_role("admin"))`.

## Integration tests (`pytest`)

`tests/conftest.py` swaps `MailService` for a `FakeMail` (via `app.dependency_overrides`) that keeps
every email in a list; tests read the OTP from it. Every test starts by clearing all lists and
re-seeding the admin. The `fake_clock` fixture moves time forward (the Python version of Jest fake timers).

`tests/test_auth.py`, numbered as in the task sheet:

1. Register → 201, user unverified
2. Duplicate email → 409
3. Login before verifying → 403
4. Wrong OTP → 400; 6th attempt blocked (429)
5. Expired OTP → 400 (fake clock, 10 min 1 s later)
6. Verify → login → JWT returned
7. Forgot-password with an unknown email → same 200 message
8. Reset → old password fails, new one works
9. A reset OTP can't be used twice
10. Change-password without a token → 401; wrong current password → 401
11. Change-password → login works with the new password
12. `/tests` without a token → 401; as a patient → 403

Plus one extra test for the 60-second resend rule.

`tests/test_catalogue.py`: full lifecycle create → list → get → update → delete; category filter,
price sort and pagination; patient `POST /tests` → 403; unknown ID → 404; update or delete an
unknown test → 404; invalid body → 422.

## Postman

1. Import both files from `postman/`, and select the **ReportBox Local** environment.
2. **Auth folder first** (after every restart): Register → copy the code from Mailpit into the `otp` variable → Verify → Login (saves `{{token}}` with `pm.environment.set("token", pm.response.json().accessToken)`) → Forgot password → copy the reset code into `resetOtp` → Reset → Change password → Login with the new password.
3. **Tests folder**: runs as the patient first (list 200, POST 403, no token 401), then logs in as the seeded admin and runs create (saves `testId`), filtered list, get, update, the three 404 cases, and delete.

Every request sends `Authorization: Bearer {{token}}` through the collection's auth setting. The public auth routes are set to "No Auth".

## Security notes

- `SECRET_KEY` lives in `.env`, which `.gitignore` keeps out of Git. The app will not start without it.
- The decoder accepts only `HS256` and checks `iss` and `aud`.
- Sign-up always creates a `patient`. The admin is seeded, never registered.
- Login gives the same 401 for a wrong email and a wrong password, and the "not verified" 403 is only shown after a correct password.
- If the email can't be sent (Mailpit not running), register returns 503 and the user is not created, so you can register again.
