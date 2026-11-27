# Sri Mangalam Chit Funds - Web Application

Brand name: set `BRAND_NAME` env var (default in `app.py`). Logo: `static/logo.svg`.

Flask + SQLite (SQL tables) web app built for a security-testing training exercise.

## Demo data
Set `SEED_DEMO=1` to add 10 fictional sample members (only when the members table is empty). On Windows PowerShell: `$env:SEED_DEMO="1"; python app.py`. `render.yaml` already enables it; set `SEED_DEMO` to `0` on Render to disable.

Easiest way locally: `python seed_demo.py` (adds the 10 samples to your existing database, even if it already has members).

## Features
- Public site with chit plans and seat availability
- 7-section registration form (personal, address, KYC, nominee, guarantor, bank, declaration) with strict server-side validation
- SQL database (`chitfund.db`): `admins`, `chit_groups`, `members`, `enrollments`, `payments`, `audit_log`
- Admin login, members dashboard (stats, search, filters), member detail page, KYC verify/reject, audit log

## Run locally
```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:5000
```
Default admin: `admin` / `Admin@12345` (override with env vars `ADMIN_USER`, `ADMIN_PASSWORD`, `SECRET_KEY`).
The database is created automatically on first start.

## Deploy free on Render (app + free Postgres)
1. Create a free GitHub account, then a new empty repository (e.g. `chitfund`).
2. In the project folder (VS Code terminal):
   ```
   git init
   git add .
   git commit -m "Chit fund app"
   git branch -M main
   git remote add origin https://github.com/<your-username>/chitfund.git
   git push -u origin main
   ```
   (`.gitignore` already keeps `venv/` and `chitfund.db` out.)
3. Sign up at https://render.com with GitHub.
4. Dashboard > **New +** > **Blueprint** > pick your repo. Render reads `render.yaml`, creates the web service and a free Postgres database.
5. When asked for `ADMIN_PASSWORD`, type a strong password (this is your admin login; username is `admin`).
6. Click **Apply**. After the build, your site is live at `https://mangalam-chit.onrender.com` (or similar).
Notes: the free web service sleeps when idle (first visit takes ~30-60 s). Render's free Postgres expires after about 30 days, which fits the 1-month exercise.
Locally the app still uses SQLite automatically; it only uses Postgres when `DATABASE_URL` is set.

## Security baseline (so testers have a hardened target to assess)
Parameterised SQL, hashed passwords, CSRF tokens, session cookie flags, login lockout after 5 failures, CSP and other security headers, input allow-list validation, masked sensitive data, audit logging, open-redirect protection.
Ideas for testers: rate limiting on registration, TLS/HSTS config, IDOR checks on `/member/<id>`, session fixation, header review, dependency scanning, encryption of bank data at rest.
