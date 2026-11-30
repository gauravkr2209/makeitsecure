# MakeItSecure — Passive Multi-Agent Website Security Auditor

Paste a website URL. Six checker agents audit it **passively** and explain
every flaw in plain language, with fix steps and a downloadable report.

> **Passive checks only.** MakeItSecure only reads public HTTP responses
> and public DNS records. It never port-scans, brute-forces, injects
> payloads, logs in, fuzzes directories, or attacks a site in any way.
> Scan only sites you own or have permission to test.

## What it does

- **Score 0–100 + grade A–F** from finding severities
  (Critical −25, High −15, Medium −8, Low −3, Info 0)
- **Findings grouped by severity**, each with evidence, a plain-language
  explanation and concrete fix steps
- **Scan history** saved in SQLite; **Markdown report download**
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
via `llm.py`. One agent failing never kills the scan.

## Honest scope (MVP)

- **6 passive agents.** The roadmap is 20–30 agents (open-port info via
  public data, mixed-content detection, JS library inventory, security.txt,
  email-auth alignment checks, etc.) — the orchestrator is built so new
  agents are one module + one line in the `AGENTS` list.
- **Passive only, by design.** Active vulnerability probing of sites you
  do not own is unauthorised access. MakeItSecure will never do it.
- **No auth, no payments yet.** The `Scan`/`Finding` models set up
  history now; accounts and premium subscriptions come later.

## Run locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # optional: add GEMINI_API_KEY and/or NEBIUS_API_KEY
python manage.py migrate
python manage.py runserver
```

Open http://127.0.0.1:8000 — paste a URL and scan.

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
