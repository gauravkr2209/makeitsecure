"""LLM explanation layer — Gemini explains findings in plain language.

Rules (non-negotiable):
- Only called when GEMINI_API_KEY is set. Otherwise template explanations.
- Never fake LLM output: explanations are labelled "gemini" or "template"
  so the UI can show which one the user is reading.
- Any Gemini failure (no network, bad key, bad response) falls back to
  templates silently — the scan still completes.
"""

import json

TEMPLATE_EXPLANATIONS = {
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
        "A cookie without the Secure flag can be sent over plain HTTP, "
        "where anyone on the network can read it."
    ),
    "cookie-no-httponly": (
        "A cookie readable by JavaScript can be stolen if the site ever "
        "has a cross-site scripting flaw."
    ),
    "cookie-no-samesite": (
        "Without SameSite, the browser may send the cookie along with "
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
}

GENERIC_TEMPLATE = (
    "This is a {severity} issue: {title}. Follow the fix steps below to "
    "resolve it."
)


def _template_explain(findings):
    out = {}
    for f in findings:
        text = TEMPLATE_EXPLANATIONS.get(f["code"])
        if not text:
            text = GENERIC_TEMPLATE.format(
                severity=f["severity"].lower(), title=f["title"]
            )
        out[f["code"]] = text
    return out, False


def explain_findings(findings, url, api_key):
    """Return (explanations_by_code, ai_used)."""
    if not api_key:
        return _template_explain(findings)
    try:
        import google.generativeai as genai

        genai.configure(api_key=api_key)
        model = genai.GenerativeModel("gemini-2.0-flash")
        items = "\n".join(
            f"- [{f['code']}] ({f['severity']}) {f['title']}: {f['evidence'][:300]}"
            for f in findings
        )
        prompt = (
            "You are a web security expert explaining scan findings to a "
            "website owner who is not a security expert. For each finding "
            "below, write ONE plain-language sentence explaining why it "
            "matters and what could go wrong. Reply with ONLY a JSON object "
            "mapping each finding code to its one-sentence explanation, "
            "e.g. {\"missing-csp\": \"...\"}.\n\n"
            f"Website: {url}\nFindings:\n{items}"
        )
        resp = model.generate_content(prompt)
        text = (resp.text or "").strip()
        if text.startswith("```"):
            text = text.strip("`").strip()
            if text.lower().startswith("json"):
                text = text[4:].strip()
        parsed = json.loads(text)
        out = {}
        for f in findings:
            explanation = parsed.get(f["code"])
            if explanation:
                out[f["code"]] = str(explanation).strip()
            else:
                out[f["code"]] = TEMPLATE_EXPLANATIONS.get(
                    f["code"],
                    GENERIC_TEMPLATE.format(
                        severity=f["severity"].lower(), title=f["title"]
                    ),
                )
        return out, True
    except Exception:
        return _template_explain(findings)
