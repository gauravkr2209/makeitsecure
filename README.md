# MakeItSecure — Passive Multi-Agent Website Security Auditor

Paste a website URL. Six checker agents audit it **passively** and explain
every flaw in plain language, with fix steps and a downloadable report.

> **Passive checks only.** MakeItSecure only reads public HTTP responses
> and public DNS records. It never port-scans, brute-forces, injects
> payloads, logs in, fuzzes directories, or attacks a site in any way.
> Scan only sites you own or have permission to test.

## What it does

- **Score 0–100 + grade A–F** from finding severities
  (Critical −25, High −15, Medium −8, Low −3, Info 0), capped per
  agent category (see "Scoring precision rules" — v4)
- **Findings grouped by severity**, each with evidence, a plain-language
  explanation and concrete fix steps
- **Per-agent summary** on the results page — the six agents with their
  issue counts, so it is clear which check produced what
- **Scan history** saved in the database; **Markdown report download**
- **Accounts + one-click demo login (v4)** — sign up / log in with
  Django built-in auth (passwords hashed with PBKDF2, never stored
  plain), a **My scans** dashboard per user, and a demo account with
  example scans. Scanning itself needs no login; anonymous scans still
  work and are not tied to any account.
- **Own-site hardening (v4)** — MakeItSecure sends real security
  headers (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy,
  Permissions-Policy) and Secure/HttpOnly/SameSite=Lax cookies in
  production, so it scores 90+ on its own scanner.
- **LinkedIn-ready preview** — Open Graph + Twitter Card tags and a
  1200×630 banner (`static/scanner/og-banner.png`), so sharing the link
  shows a rich card
- **AI explanations with a fallback chain** — Gemini first
  (`GEMINI_API_KEY`), then Nebius Token Factory (`NEBIUS_API_KEY`,
  default model `deepseek-ai/DeepSeek-V4.1-Flash-1017-fast`, overridable
  with `NEBIUS_MODEL`), then built-in plain-language guidance. Each
  explanation is labelled honestly in the UI by which provider wrote it
  — nothing is ever presented as AI-reviewed when it was not

## Architecture

Django project `makeitsecure`, app `scanner`. The checker agents are plain
framework-independent Python under `scanner/agents/` — the orchestrator
imports them, so they can be reused outside Django later.

| Agent | What it checks |
|---|---|
| `SecurityHeadersAgent` | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy from response headers |
| `TLSAgent` | Certificate validity + days to expiry, negotiated TLS version, HSTS header |
| `CookieAgent` | Secure / HttpOnly / SameSite flags on Set-Cookie headers |
| `ExposedFilesAgent` | HEAD-only existence checks for `/.env`, `/.git/HEAD`, `/robots.txt`, `/sitemap.xml` — reports only whether the resource responds, never downloads content |
| `DNSAgent` | A/AAAA, MX, SPF and DMARC records via dnspython |
| `HTTPSAgent` | HTTP→HTTPS redirect behaviour and HTTPS availability |

`orchestrator.py` normalises the URL, makes **one** GET to the target
(10s timeout), runs all six agents, scores, and attaches explanations
via `llm.py`. One agent failing never kills the scan. Agents test the
URL the visitor actually lands on (after redirects) — the final scheme,
host and port — and every finding is tagged with the agent that
produced it.

## Scoring precision rules

The score is only as honest as the deductions behind it:

- **Per-category caps (v4).** Each agent's non-Critical deductions are
  capped: Security Headers 15, Cookies 12, DNS 15, TLS 15, HTTPS 8,
  Exposed Files uncapped. Five missing headers are one systemic
  misconfiguration, not five separate vulnerabilities — uncapped, they
  cost a normal site 27–37 points. Critical findings (exposed .env,
  expired certificate) always count in full and bypass the cap.
  Measured 4 Dec 2026 (v4, local): Mist Gardens 63 → **85**, example.com
  47 → **69** (still clearly lower — it also lacks HSTS and the HTTP→HTTPS
  redirect), makeitsecure.onrender.com 58 → **65** before its own
  headers were fixed, **100** after (all checks pass on HTTPS).
- **X-Frame-Options / X-Content-Type-Options are Low (v4).** On their
  own they are defence-in-depth; CSP (High) is the heavyweight miss.
- **Cookies are grouped by flag, not per cookie.** Three cookies
  missing Secure is one systemic misconfiguration (−8), not three
  findings (−24). Maximum cookie deduction is 12 points (v4 cap).
- **Email auth (SPF/DMARC) does not apply to hosting subdomains.**
  A `*.vercel.app` / `*.netlify.app` / `*.github.io` site never sends
  mail from that address, so missing SPF/DMARC is reported as Info,
  not −16. (A `*.vercel.app` site once lost 16 points for this.)
- **Exposed-file checks distrust SPA fallbacks.** A 200 for `/.env`
  whose body looks like the site's own homepage is reported as
  "could not confirm" (Medium), not Critical — many single-page apps
  answer 200 with their index page for any unknown path.
- **No double-counting.** A CSP `frame-ancestors` directive already
  covers clickjacking, so a missing X-Frame-Options is not flagged
  then. A plain-HTTP site is flagged once by the TLS agent, not again
  by the HTTPS agent.
- **Passing checks get confirmations, not "fix" language.** Every
  Info finding explains what is good; nothing is ever labelled an
  issue to resolve when it passed.
- **Missing-header evidence shows what IS present** — HTTP status plus
  the list of security headers the response does carry.

## Honest scope (v4)

- **6 passive agents.** The roadmap is 20–30 agents (open-port info via
  public data, mixed-content detection, JS library inventory, security.txt,
  email-auth alignment checks, etc.) — the orchestrator is built so new
  agents are one module + one line in the `AGENTS` list.
- **Passive only, by design.** Active vulnerability probing of sites you
  do not own is unauthorised access. MakeItSecure will never do it.
- **Auth, no payments yet.** Accounts use Django built-in auth only
  (PBKDF2 password hashing). The demo account is a shared account with
  public example scans — do not store anything private in it. Premium
  subscriptions come later.

## Run locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # optional: add GEMINI_API_KEY and/or NEBIUS_API_KEY
python manage.py migrate
python manage.py seed_demo_user   # optional: demo account + 3 example scans
python manage.py runserver
```

Open http://127.0.0.1:8000 — paste a URL and scan. Sign up, or click
**Try the demo account** for a one-click demo login.

Database: without `DATABASE_URL` the app uses local SQLite
(`db.sqlite3`). Set `DATABASE_URL` to a Postgres connection string to
use PostgreSQL instead (see "Deploy free" — Render's SQLite file is
ephemeral and is wiped on redeploy).

## Deploy free

Streamlit Cloud does **not** run Django. Free options from GitHub:

- **PythonAnywhere** (free tier): upload the repo, create a virtualenv,
  set the WSGI file to `makeitsecure/wsgi.py`, add env vars in the
  Web tab. Easiest for Django.
- **Railway / Render** (free tier): connect the GitHub repo, set the
  start command to `gunicorn makeitsecure.wsgi`, add env vars
  (`DJANGO_SECRET_KEY`, `DEBUG=False`,
  `ALLOWED_HOSTS=<your-domain>`, `GEMINI_API_KEY`, `NEBIUS_API_KEY`).

Production checklist: `DEBUG=False`, a real random `DJANGO_SECRET_KEY`,
`ALLOWED_HOSTS` set to your domain, and a `GEMINI_API_KEY` from
[Google AI Studio](https://aistudio.google.com/apikey) (free tier)
and/or a `NEBIUS_API_KEY` from Nebius Token Factory.

**Database on Render (v4, important):** do NOT add a Render Postgres
service — Render's free Postgres expires after 90 days, and a second
free service would eat the 750 free hours/month budget (the web service
already uses ~720h kept awake). Use a free external Postgres instead —
**Neon (neon.tech)** or **Supabase (supabase.com)** — and paste its
connection string as `DATABASE_URL` in the Render dashboard. Without
`DATABASE_URL` the app runs on SQLite, but users and scan history are
lost on every redeploy. After the first deploy, set `DEMO_PASSWORD` in
Render too, then run once in the Render shell:
`python manage.py seed_demo_user` — this creates the demo account with
its 3 example scans. Redeploy after pushing for the new code to go live
(Render auto-deploy is not guaranteed for this repo — click **Manual
Deploy** in the dashboard if it does not pick the push up).

## Notes

- **API keys live only in env vars, never in the repo.** Locally they go
  in `.env` (gitignored); in production they go in the host's env-var
  settings. `.env.example` lists the variable names with placeholder
  values only. Never paste a real key into code, docs or a commit.
- `google-generativeai` is deprecated upstream (Google ended support and
  points to the `google.genai` package). It still works, but the LLM
  layer should migrate to `google-genai` in a follow-up.
- Python 3.11+ required. Tested on Python 3.12, Django 6.1.
- **Restricted networks:** on networks with an egress proxy or blocked
  UDP/53 (e.g. sandboxes), the TLS agent reads the certificate from the
  scan's own HTTPS connection and the DNS agent falls back to the system
  resolver, reporting SPF/DMARC/MX as unverifiable rather than missing.
  On an open network all checks run directly.
