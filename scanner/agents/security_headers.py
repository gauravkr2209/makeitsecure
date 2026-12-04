"""SecurityHeadersAgent — checks response security headers (passive read only).

Reads the headers of the single GET the orchestrator already made.
No extra requests.

Host policy (v6): on a known app-hosting subdomain (see
dns_agent.HOSTING_SUFFIXES — e.g. *.streamlit.app, *.vercel.app) the
response headers are set by the platform, not by the site owner's code.
Missing headers there are still shown, labelled "set by your host",
but downgraded to Info (no points) — grading a Streamlit app F for
headers its owner cannot change is exactly the kind of false detail
that makes the scanner look fake.
"""

from .base import finding, header_context
from .dns_agent import is_hosting_subdomain

# header name -> (missing severity, title, fix)
#
# v4 precision: X-Frame-Options and X-Content-Type-Options are Low, not
# Medium. On their own they are defence-in-depth: a missing XFO only
# matters if the site has sensitive actions that can be framed, and a
# missing nosniff only matters if the site serves user-controlled
# content with a sniffable type. CSP (High) remains the heavyweight
# header miss. The per-category cap in the orchestrator is what stops
# five header misses stacking to -37; the severities below keep the
# individual findings honest.
CHECKS = [
    (
        "content-security-policy",
        "High",
        "Missing Content-Security-Policy header",
        "Add a Content-Security-Policy header, e.g. "
        "`default-src 'self'; script-src 'self'; object-src 'none'`. "
        "Start in report-only mode (Content-Security-Policy-Report-Only) "
        "to find breakage before enforcing.",
        "missing-csp",
    ),
    (
        "x-frame-options",
        "Low",
        "Missing X-Frame-Options header",
        "Send `X-Frame-Options: DENY` (or `SAMEORIGIN` if framing by your "
        "own pages is required). Modern alternative: "
        "`Content-Security-Policy: frame-ancestors 'none'`.",
        "missing-xfo",
    ),
    (
        "x-content-type-options",
        "Low",
        "Missing X-Content-Type-Options header",
        "Send `X-Content-Type-Options: nosniff` so browsers never "
        "guess (sniff) a response's content type.",
        "missing-xcto",
    ),
    (
        "referrer-policy",
        "Low",
        "Missing Referrer-Policy header",
        "Send a Referrer-Policy such as "
        "`strict-origin-when-cross-origin` to limit what the browser "
        "leaks in the Referer header.",
        "missing-referrer-policy",
    ),
    (
        "permissions-policy",
        "Low",
        "Missing Permissions-Policy header",
        "Send a Permissions-Policy disabling browser features the site "
        "does not use, e.g. `camera=(), microphone=(), geolocation=()`.",
        "missing-permissions-policy",
    ),
]


def run(ctx):
    """ctx: orchestrator context dict (headers from the fetched response)."""
    findings = []
    response = ctx.get("response")
    if response is None:
        return [
            finding(
                "Info",
                "Security headers not checked — site did not respond",
                f"Could not fetch {ctx['url']}: {ctx.get('error', 'unknown error')}",
                "Make the site reachable over HTTP(S) and scan again.",
                "headers-fetch-failed",
            )
        ]
    headers = {k.lower(): v for k, v in response.headers.items()}
    context = header_context(response)
    csp_value = headers.get("content-security-policy", "")
    hosted = is_hosting_subdomain(ctx.get("host", ""))
    for name, severity, title, fix, code in CHECKS:
        value = headers.get(name)
        if value:
            findings.append(
                finding(
                    "Info",
                    f"{name} present",
                    f"{name}: {value[:200]}",
                    "Header is set. Keep it and review the value "
                    "periodically.",
                    f"ok-{code}",
                )
            )
            continue
        # Precision: a CSP frame-ancestors directive already does
        # X-Frame-Options' job — flagging its absence would double-count
        # the same clickjacking protection.
        if name == "x-frame-options" and "frame-ancestors" in csp_value:
            findings.append(
                finding(
                    "Info",
                    "X-Frame-Options not needed — CSP frame-ancestors set",
                    f"CSP frame-ancestors already blocks framing: "
                    f"{csp_value[:200]}",
                    "No action needed. Keep frame-ancestors in the CSP.",
                    "ok-xfo-covered",
                )
            )
            continue
        if hosted:
            # The hosting platform sets this header, not the site owner.
            # Show it, labelled, but do not charge points for it.
            findings.append(
                finding(
                    "Info",
                    f"{title} — set by your host",
                    f"Response headers do not include {name}. {context} "
                    f"Final URL: {ctx.get('final_url', ctx['url'])} "
                    f"This header is set by the hosting platform "
                    f"({ctx.get('host', '')}), not by the site's own code.",
                    "No action needed here — your hosting platform "
                    "controls this header. If you move to your own "
                    f"domain or server, {fix[0].lower() + fix[1:]}",
                    f"{code}-host",
                )
            )
            continue
        findings.append(
            finding(
                severity,
                title,
                f"Response headers do not include {name}. {context} "
                f"Final URL: {ctx.get('final_url', ctx['url'])}",
                fix,
                code,
            )
        )
    return findings
