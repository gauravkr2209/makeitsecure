"""LLM explanation layer — Gemini and Nebius explain findings in plain language.

Explanation chain (first success wins):
1. Gemini (GEMINI_API_KEY) — model gemini-3.8-flash.
2. Nebius Token Factory (NEBIUS_API_KEY) — OpenAI-compatible chat
   completions, default model deepseek-ai/DeepSeek-V4.1-Flash-1017-fast,
   overridable with NEBIUS_MODEL.
3. Built-in template explanations.

Rules (non-negotiable):
- Never fake LLM output: explanations are labelled "gemini", "nebius" or
  "template" so the UI can show which one the user is reading.
- Any provider failure (no network, bad key, bad response) falls through
  to the next provider, then to templates silently — the scan still
  completes.
"""

import json
import os
import urllib.request

TEMPLATE_EXPLANATIONS = {
    # --- real issues (unchanged wording, kept tight) ---
    "missing-csp": (
        "Without a Content-Security-Policy, a single injected script can run "
        "in your visitors' browsers. The policy tells the browser exactly "
        "which sources are allowed to load scripts, styles and images."
    ),
    "missing-xfo": (
        "Without this header, another site can load your pages inside an "
        "invisible frame and trick visitors into clicking things they did "
        "not mean to (clickjacking)."
    ),
    "missing-xcto": (
        "Without nosniff, browsers may guess a file's type. An attacker "
        "could upload a file that the browser then treats as executable "
        "script."
    ),
    "missing-referrer-policy": (
        "Without a referrer policy, browsers may send the full page URL — "
        "including anything in it — to other sites when a visitor clicks "
        "a link."
    ),
    "missing-permissions-policy": (
        "Without this header, any script on the page can request the camera, "
        "microphone or location. Locking them off removes that risk."
    ),
    "missing-hsts": (
        "HSTS tells browsers to only ever use HTTPS for your site. Without "
        "it, a first visit over plain HTTP can be intercepted."
    ),
    "no-https": (
        "Everything between your visitors and the site travels in plain "
        "text without HTTPS — readable and changeable by anyone on the "
        "network."
    ),
    "cert-expired": (
        "Browsers refuse expired certificates outright, so visitors see a "
        "full-page security warning instead of your site."
    ),
    "cert-expiring-soon": (
        "Certificates expire without warning. If this one lapses, visitors "
        "will be blocked by their browsers until it is renewed."
    ),
    "cert-expiring-30d": (
        "The certificate is still valid, but renewal should be scheduled "
        "now so it never lapses."
    ),
    "tls-old-version": (
        "Old TLS versions have known weaknesses. Modern browsers expect "
        "TLS 1.2 or newer."
    ),
    "cookie-no-secure": (
        "Cookies without the Secure flag can be sent over plain HTTP, "
        "where anyone on the network can read them."
    ),
    "cookie-no-httponly": (
        "Cookies readable by JavaScript can be stolen if the site ever "
        "has a cross-site scripting flaw."
    ),
    "cookie-no-samesite": (
        "Without SameSite, the browser may send cookies along with "
        "requests from other sites, which enables cross-site request "
        "forgery tricks."
    ),
    "env-exposed": (
        "A .env file usually holds database passwords and API keys. If it "
        "is reachable from the web, anyone can read your secrets."
    ),
    "git-exposed": (
        "An exposed .git directory lets anyone download your full source "
        "history, including secrets that were ever committed."
    ),
    "env-exposed-unconfirmed": (
        "The server answered for this path, but the reply looks like the "
        "site's own main page — many sites return that page for any "
        "unknown address. It is not certain the file is really exposed, "
        "so check the address in a browser before acting."
    ),
    "git-exposed-unconfirmed": (
        "The server answered for this path, but the reply looks like the "
        "site's own main page — many sites return that page for any "
        "unknown address. It is not certain the directory is really "
        "exposed, so check the address in a browser before acting."
    ),
    "missing-spf": (
        "Without SPF, anyone can send email that claims to come from your "
        "domain — the classic setup for phishing your users."
    ),
    "missing-dmarc": (
        "Without DMARC, receiving mail servers have no instruction for "
        "what to do with mail that fails your SPF/DKIM checks, so spoofed "
        "mail is more likely to reach inboxes."
    ),
    "http-no-redirect": (
        "Visitors who type the plain http:// address stay on unencrypted "
        "HTTP instead of being moved to HTTPS."
    ),
    "http-redirect-not-https": (
        "The site redirects, but not to its secure version — visitors can "
        "still end up on an unencrypted page."
    ),
    "dns-no-resolve": (
        "If the domain does not resolve, nobody can reach the site by name."
    ),
    # --- passing checks: confirmations, never "fix" language ---
    "ok-missing-csp": (
        "The site sends a Content-Security-Policy, so browsers only allow "
        "scripts, styles and images from the sources the policy names."
    ),
    "ok-missing-xfo": (
        "The site sends X-Frame-Options, so other sites cannot load its "
        "pages inside a frame (clickjacking protection)."
    ),
    "ok-xfo-covered": (
        "No X-Frame-Options header is needed here — the "
        "Content-Security-Policy already blocks framing with "
        "frame-ancestors."
    ),
    "ok-missing-xcto": (
        "The site sends X-Content-Type-Options: nosniff, so browsers "
        "never guess a file's type."
    ),
    "ok-missing-referrer-policy": (
        "The site sends a Referrer-Policy, so browsers limit what the "
        "page URL leaks to other sites."
    ),
    "ok-missing-permissions-policy": (
        "The site sends a Permissions-Policy, so unused browser features "
        "like camera and microphone stay switched off."
    ),
    "ok-hsts": (
        "HSTS is on, so browsers will only ever use HTTPS for this site."
    ),
    "ok-cert-valid": (
        "The TLS certificate is valid and unexpired, so browsers trust "
        "the connection."
    ),
    "ok-tls-version": (
        "The server uses a modern TLS version, so the encrypted "
        "connection meets current standards."
    ),
    "ok-no-cookies": (
        "The site sets no cookies, so there are no cookie flags to get "
        "wrong."
    ),
    "ok-cookie-flags": (
        "The cookies carry the Secure, HttpOnly and SameSite flags, so "
        "they are protected in transit, from scripts, and from "
        "cross-site requests."
    ),
    "ok-env-exposed-hidden": (
        "The .env file is not publicly reachable — good, it stays out of "
        "the web root."
    ),
    "ok-git-exposed-hidden": (
        "The .git directory is not publicly reachable — good, the source "
        "history stays private."
    ),
    "ok-robots-public": (
        "robots.txt is meant to be public. It only matters that it does "
        "not leak private paths."
    ),
    "ok-sitemap-public": (
        "sitemap.xml is meant to be public. It only matters that it does "
        "not leak private paths."
    ),
    "ok-robots-public-hidden": (
        "No robots.txt is published. Nothing to check here."
    ),
    "ok-sitemap-public-hidden": (
        "No sitemap.xml is published. Nothing to check here."
    ),
    "ok-dns-resolves": (
        "The domain resolves to an IP address, so visitors can reach it "
        "by name."
    ),
    "ok-dns-system-resolver": (
        "The domain resolves, but direct DNS queries are blocked from "
        "the scanner's network, so record details could not be read."
    ),
    "ok-mx": (
        "The domain publishes mail servers, so it can receive email."
    ),
    "no-mx": (
        "The domain publishes no mail servers — fine if it never "
        "receives email."
    ),
    "ok-spf": (
        "An SPF record is published, so receivers can check which "
        "servers may send mail for this domain."
    ),
    "ok-dmarc": (
        "A DMARC record is published, so receivers know what to do with "
        "mail that fails the domain's checks."
    ),
    "spf-not-applicable": (
        "Email authentication does not apply here — this is a hosting "
        "subdomain, and mail for the project would come from its own "
        "domain, not the hosting platform."
    ),
    "dmarc-not-applicable": (
        "Email authentication does not apply here — this is a hosting "
        "subdomain, and mail for the project would come from its own "
        "domain, not the hosting platform."
    ),
    "ok-https-scheme": (
        "The site is served over HTTPS, so traffic between visitors and "
        "the site is encrypted."
    ),
    "ok-http-redirect": (
        "Plain HTTP requests are redirected to HTTPS, so nobody stays on "
        "the unencrypted version."
    ),
    # --- could not verify: environment limits, not site flaws ---
    "mx-unverifiable": (
        "This record could not be checked from the scanner's network — "
        "that is a limit of this scan, not a flaw in the site."
    ),
    "spf-unverifiable": (
        "This record could not be checked from the scanner's network — "
        "that is a limit of this scan, not a flaw in the site."
    ),
    "dmarc-unverifiable": (
        "This record could not be checked from the scanner's network — "
        "that is a limit of this scan, not a flaw in the site."
    ),
    "tls-unverifiable": (
        "The certificate could not be inspected from the scanner's "
        "network, so its expiry and issuer are unknown — the site itself "
        "still loaded over HTTPS."
    ),
    "cert-parse-failed": (
        "The certificate was retrieved but its dates could not be read, "
        "so its expiry is unknown."
    ),
    "http-unreachable-ok": (
        "Plain HTTP does not respond while HTTPS works — fine for an "
        "HTTPS-only site."
    ),
    "http-only-noted": (
        "The site is served over plain HTTP — the TLS check already "
        "flags the missing HTTPS once, so this is just a note, not a "
        "second deduction."
    ),
    "site-unreachable": (
        "The site could not be reached over HTTP and no HTTPS version "
        "was scanned, so the site may be down."
    ),
    "headers-fetch-failed": (
        "The site did not respond, so its security headers could not be "
        "checked."
    ),
    "cookies-fetch-failed": (
        "The site did not respond, so its cookies could not be checked."
    ),
    "cookie-unparsable": (
        "One cookie header could not be read, so its flags could not be "
        "checked."
    ),
    "agent-error": (
        "This check hit an error and could not run — re-run the scan to "
        "try again."
    ),
}

GENERIC_TEMPLATE = (
    "This is a {severity} issue: {title}. Follow the fix steps below to "
    "resolve it."
)

GENERIC_TEMPLATE_INFO = "Passed check: {title}."

NEBIUS_API_URL = "https://api.tokenfactory.nebius.com/v1/chat/completions"
NEBIUS_DEFAULT_MODEL = "deepseek-ai/DeepSeek-V4.1-Flash-1017-fast"
NEBIUS_TIMEOUT = 30


def _generic(severity, title):
    """Fallback text when no template covers a code. Passing checks get a
    confirmation, never 'fix' language."""
    if severity == "Info":
        return GENERIC_TEMPLATE_INFO.format(title=title)
    return GENERIC_TEMPLATE.format(severity=severity.lower(), title=title)


def _template_explain(findings):
    out = {}
    for f in findings:
        text = TEMPLATE_EXPLANATIONS.get(f["code"])
        if not text:
            text = _generic(f["severity"], f["title"])
        out[f["code"]] = text
    return out


def _build_prompt(findings, url):
    items = "\n".join(
        f"- [{f['code']}] ({f['severity']}) {f['title']}: {f['evidence'][:300]}"
        for f in findings
    )
    return (
        "You are a web security expert explaining scan findings to a "
        "website owner who is not a security expert. For each finding "
        "below, write ONE plain-language sentence explaining why it "
        "matters and what could go wrong. Reply with ONLY a JSON object "
        "mapping each finding code to its one-sentence explanation, "
        "e.g. {\"missing-csp\": \"...\"}.\n\n"
        f"Website: {url}\nFindings:\n{items}"
    )


def _strip_code_fences(text):
    text = (text or "").strip()
    if text.startswith("```"):
        text = text.strip("`").strip()
        if text.lower().startswith("json"):
            text = text[4:].strip()
    return text


def _merge_with_templates(findings, parsed):
    """Fill explanations from parsed LLM JSON, templates for any gaps."""
    out = {}
    for f in findings:
        explanation = parsed.get(f["code"])
        if explanation:
            out[f["code"]] = str(explanation).strip()
        else:
            out[f["code"]] = TEMPLATE_EXPLANATIONS.get(
                f["code"],
                _generic(f["severity"], f["title"]),
            )
    return out


def _gemini_explain(findings, url, api_key):
    """Return explanations dict, or raise on any failure."""
    import google.generativeai as genai

    genai.configure(api_key=api_key)
    model = genai.GenerativeModel("gemini-3.8-flash")
    resp = model.generate_content(_build_prompt(findings, url))
    parsed = json.loads(_strip_code_fences(resp.text))
    return _merge_with_templates(findings, parsed)


def _nebius_explain(findings, url, api_key, model):
    """Return explanations dict, or raise on any failure.

    OpenAI-compatible chat completions over plain urllib — no new
    dependency. 30s timeout.
    """
    body = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "user", "content": _build_prompt(findings, url)}
            ],
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        NEBIUS_API_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=NEBIUS_TIMEOUT) as response:
        data = json.load(response)
    text = data["choices"][0]["message"]["content"]
    parsed = json.loads(_strip_code_fences(text))
    return _merge_with_templates(findings, parsed)


def _gemini_text(prompt):
    """Return free text from Gemini, or raise on any failure."""
    import google.generativeai as genai

    genai.configure(api_key=os.environ.get("GEMINI_API_KEY", ""))
    model = genai.GenerativeModel("gemini-3.8-flash")
    resp = model.generate_content(prompt)
    return (resp.text or "").strip()


def _nebius_text(prompt, model):
    """Return free text from Nebius chat completions, or raise."""
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        NEBIUS_API_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {os.environ.get('NEBIUS_API_KEY', '')}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=NEBIUS_TIMEOUT) as response:
        data = json.load(response)
    return (data["choices"][0]["message"]["content"] or "").strip()


def generate_text(prompt):
    """Return (text, source) for a free-text prompt, or (None, "template").

    Same provider chain as explain_findings — Gemini first, then Nebius —
    and the same honesty rule: anything that is not written by a live
    model is labelled "template" by the caller. Never raises: any
    provider failure means "no live model", not an error for the user.
    Keys are read from the environment only; nothing is logged.
    """
    gemini_key = os.environ.get("GEMINI_API_KEY", "")
    if gemini_key:
        try:
            text = _gemini_text(prompt)
            if text:
                return text, "gemini"
        except Exception:
            pass
    nebius_key = os.environ.get("NEBIUS_API_KEY", "")
    if nebius_key:
        model = os.environ.get("NEBIUS_MODEL", "") or NEBIUS_DEFAULT_MODEL
        try:
            text = _nebius_text(prompt, model)
            if text:
                return text, "nebius"
        except Exception:
            pass
    return None, "template"


def explain_findings(findings, url, api_key):
    """Return (explanations_by_code, ai_used, source).

    Chain: Gemini first, then Nebius Token Factory, then built-in
    templates. `api_key` is the Gemini key (backwards compatible);
    the Nebius key and model come from the NEBIUS_API_KEY and
    NEBIUS_MODEL env vars. `source` is "gemini", "nebius" or "template".
    """
    gemini_key = api_key or os.environ.get("GEMINI_API_KEY", "")
    if gemini_key:
        try:
            return _gemini_explain(findings, url, gemini_key), True, "gemini"
        except Exception:
            pass
    nebius_key = os.environ.get("NEBIUS_API_KEY", "")
    if nebius_key:
        model = os.environ.get("NEBIUS_MODEL", "") or NEBIUS_DEFAULT_MODEL
        try:
            return (
                _nebius_explain(findings, url, nebius_key, model),
                True,
                "nebius",
            )
        except Exception:
            pass
    return _template_explain(findings), False, "template"
