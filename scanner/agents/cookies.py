"""CookieAgent — Secure / HttpOnly / SameSite flags on Set-Cookie headers.

Passive read of the cookies on the single response the orchestrator fetched.
No login, no extra requests.

Precision rule: one finding per missing flag TYPE across all cookies, not
one per cookie per flag. Three unflagged cookies are one systemic
misconfiguration, not three separate problems — per-cookie findings let
a site lose 57 points for a single root cause. The orchestrator further
caps the whole Cookies category at 12 points (v4).
"""

from http.cookies import SimpleCookie

from .base import finding

# flag -> (severity, title template, why it matters, fix, code)
FLAG_CHECKS = [
    (
        "Secure",
        "Medium",
        "Cookies missing the Secure flag",
        "Cookies without Secure can be sent over plain HTTP and "
        "intercepted.",
        "Set the Secure flag so cookies are only sent over HTTPS.",
        "cookie-no-secure",
    ),
    (
        "HttpOnly",
        "Medium",
        "Cookies missing the HttpOnly flag",
        "Cookies readable by JavaScript can be stolen if the site ever "
        "has a cross-site scripting flaw.",
        "Set the HttpOnly flag so JavaScript cannot read the cookies.",
        "cookie-no-httponly",
    ),
    (
        "SameSite",
        "Low",
        "Cookies missing the SameSite attribute",
        "Without SameSite, browsers may send cookies along with requests "
        "from other sites, which enables cross-site request forgery.",
        "Set `SameSite=Lax` (or Strict for sensitive session cookies).",
        "cookie-no-samesite",
    ),
]


def _parse_cookies(raw_cookies):
    """Return (parsed, unparsable_count). parsed is a list of
    (name, flags_set). Raw Set-Cookie values are deliberately NOT kept:
    they can contain live session/CSRF tokens, and findings are shown on
    public, unauthenticated results pages — only the cookie name and the
    flags it carries are ever reported."""
    parsed = []
    unparsable = 0
    for raw in raw_cookies:
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            unparsable += 1
            continue
        if not cookie:
            unparsable += 1
            continue
        for name, morsel in cookie.items():
            flags = set()
            if morsel.get("secure"):
                flags.add("Secure")
            if morsel.get("httponly"):
                flags.add("HttpOnly")
            samesite = (morsel.get("samesite") or "").strip().lower()
            if samesite in ("lax", "strict", "none"):
                flags.add("SameSite")
            parsed.append((name, flags))
    return parsed, unparsable


def run(ctx):
    findings = []
    response = ctx.get("response")
    if response is None:
        return [
            finding(
                "Info",
                "Cookies not checked — site did not respond",
                f"Could not fetch {ctx['url']}: {ctx.get('error', 'unknown error')}",
                "Make the site reachable over HTTP(S) and scan again.",
                "cookies-fetch-failed",
            )
        ]
    raw_cookies = response.headers.get_list("Set-Cookie") if hasattr(
        response.headers, "get_list"
    ) else []
    if not raw_cookies:
        # requests' CaseInsensitiveDict collapses duplicates; fall back to raw.
        raw = response.raw.headers.getlist("Set-Cookie") if response.raw else []
        raw_cookies = raw
    if not raw_cookies:
        return [
            finding(
                "Info",
                "No cookies set by the site",
                "The response sets no cookies, so there are no cookie "
                "flags to audit.",
                "No action needed.",
                "ok-no-cookies",
            )
        ]

    parsed, unparsable = _parse_cookies(raw_cookies)
    if not parsed:
        findings.append(
            finding(
                "Info",
                "Cookie flags could not be read",
                f"The response sets {len(raw_cookies)} cookie header(s), "
                "but none could be parsed, so their flags were not audited.",
                "Check the Set-Cookie headers manually.",
                "cookie-unparsable",
            )
        )
        return findings

    # One finding per missing flag type, naming every affected cookie and
    # the flags it DOES carry — never a raw header value.
    for flag, severity, title, why, fix, code in FLAG_CHECKS:
        missing = [(name, flags) for name, flags in parsed if flag not in flags]
        if not missing:
            continue
        if len(missing) == 1:
            title = f"{title} — '{missing[0][0]}'"
        else:
            title = f"{title} ({len(missing)} cookies)"
        details = "; ".join(
            f"'{n}' (has: {', '.join(sorted(f)) or 'no flags'})"
            for n, f in missing
        )
        if flag == "HttpOnly" and any(n == "csrftoken" for n, _ in missing):
            # Django's CSRF cookie is readable by JavaScript by design
            # (CSRF_COOKIE_HTTPONLY defaults to False so JS can read it
            # for AJAX). The generic "set HttpOnly" fix is misleading
            # for it — give the real Django fix instead.
            fix = (
                fix
                + " Django note: 'csrftoken' is Django's CSRF cookie, "
                "readable by JavaScript by design (CSRF_COOKIE_HTTPONLY "
                "defaults to False so JavaScript can read it for AJAX "
                "requests). To set it, add CSRF_COOKIE_HTTPONLY = True "
                "in settings.py — note this can break JavaScript fetch "
                "flows that read the token."
            )
        findings.append(
            finding(
                severity,
                f"{title} ({len(missing)} of {len(parsed)} cookies)",
                f"{why} Affected: {details}.",
                fix,
                code,
            )
        )

    if not findings:
        findings.append(
            finding(
                "Info",
                f"All {len(parsed)} cookie(s) have Secure, HttpOnly and "
                "SameSite flags",
                "Every cookie set by the response carries all three flags.",
                "No action needed.",
                "ok-cookie-flags",
            )
        )
    elif unparsable:
        findings.append(
            finding(
                "Info",
                f"{unparsable} cookie header(s) could not be parsed",
                "Some Set-Cookie headers could not be read, so their "
                "flags were not audited.",
                "Check the Set-Cookie headers manually.",
                "cookie-unparsable",
            )
        )
    return findings
