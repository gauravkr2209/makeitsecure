"""CookieAgent — Secure / HttpOnly / SameSite flags on Set-Cookie headers.

Passive read of the cookies on the single response the orchestrator fetched.
No login, no extra requests.
"""

from http.cookies import SimpleCookie

from .base import finding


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
    for raw in raw_cookies:
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            continue
        for name, morsel in cookie.items():
            flags = []
            issues = []
            if morsel.get("secure"):
                flags.append("Secure")
            else:
                issues.append(
                    (
                        "Medium",
                        f"Cookie '{name}' missing Secure flag",
                        "Cookie can be sent over plain HTTP and intercepted.",
                        "Set the Secure flag so the cookie is only sent "
                        "over HTTPS.",
                        "cookie-no-secure",
                    )
                )
            if morsel.get("httponly"):
                flags.append("HttpOnly")
            else:
                issues.append(
                    (
                        "Medium",
                        f"Cookie '{name}' missing HttpOnly flag",
                        "Cookie is readable by JavaScript; an XSS flaw "
                        "could steal it.",
                        "Set the HttpOnly flag so JavaScript cannot read "
                        "the cookie.",
                        "cookie-no-httponly",
                    )
                )
            samesite = (morsel.get("samesite") or "").strip().lower()
            if samesite in ("lax", "strict", "none"):
                flags.append(f"SameSite={samesite}")
            else:
                issues.append(
                    (
                        "Low",
                        f"Cookie '{name}' missing SameSite attribute",
                        "No SameSite attribute; browsers default to Lax, "
                        "but the behaviour is not explicit.",
                        "Set `SameSite=Lax` (or Strict for sensitive "
                        "session cookies).",
                        "cookie-no-samesite",
                    )
                )
            if not issues:
                findings.append(
                    finding(
                        "Info",
                        f"Cookie '{name}' flags look good",
                        f"Flags: {', '.join(flags) or 'none'}.",
                        "No action needed.",
                        "ok-cookie-flags",
                    )
                )
            else:
                for severity, title, evidence, fix, code in issues:
                    findings.append(
                        finding(
                            severity,
                            title,
                            f"{evidence} Cookie header: {raw[:200]}",
                            fix,
                            code,
                        )
                    )
    return findings
