"""HTTPSAgent — HTTP→HTTPS redirect behaviour and HTTPS availability.

Makes at most one lightweight request: a GET to the http:// variant of
the scanned site (no redirect following). No payloads, no probing.

Precision rules:
- The http check uses the site's real base URL (host AND port). Checking
  plain http://host/ on a site that runs on :8765 tests a port nothing
  listens on and falsely reports the site unreachable.
- When the scanned site itself is plain HTTP, the missing-HTTPS problem
  is already flagged once by the TLS agent (High). This agent then
  reports Info instead of adding a second Medium for the same cause.
"""

import requests

from urllib.parse import urlparse

from .base import finding

TIMEOUT = 10
USER_AGENT = "MakeItSecure/0.1 (passive security audit)"

# Redirect statuses treated as a real redirect. 303 ("See Other") is a
# legitimate redirect — Streamlit, for example, answers plain HTTP with
# 303 to its HTTPS auth/app host. Ignoring it falsely reported "does not
# redirect to HTTPS" for sites that do redirect.
REDIRECT_STATUSES = (301, 302, 303, 307, 308)


def run(ctx):
    findings = []
    host = ctx["host"]
    scheme = ctx["scheme"]
    base_url = ctx.get("base_url", f"{scheme}://{host}").rstrip("/")

    if scheme == "https":
        findings.append(
            finding(
                "Info",
                "Site served over HTTPS",
                f"Scanned URL uses https://{host}.",
                "No action needed. Make sure plain HTTP redirects to "
                "HTTPS (checked below).",
                "ok-https-scheme",
            )
        )
    else:
        # The TLS agent already flags "Site does not use HTTPS" (High).
        # Say so once, here, instead of charging a second finding for
        # the same missing HTTPS.
        findings.append(
            finding(
                "Info",
                "Site served over plain HTTP",
                f"Scanned URL uses http://{host} — the missing HTTPS is "
                "already flagged by the TLS check.",
                "Serve the site over HTTPS (see the TLS finding).",
                "http-only-noted",
            )
        )
        return findings

    # Check the plain-HTTP variant: does it redirect to HTTPS?
    # base_url keeps the port, so non-standard ports are tested correctly.
    http_url = base_url.replace("https://", "http://", 1) + "/"
    try:
        resp = requests.get(
            http_url,
            timeout=TIMEOUT,
            allow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )
        location = resp.headers.get("Location", "")
        target_host = urlparse(location).hostname or "(no host)"
        if resp.status_code in REDIRECT_STATUSES and location.startswith(
            "https://"
        ):
            findings.append(
                finding(
                    "Info",
                    "HTTP redirects to HTTPS",
                    f"{http_url} returns {resp.status_code} to "
                    f"{location[:200]} (target host: {target_host}).",
                    "No action needed.",
                    "ok-http-redirect",
                )
            )
        elif resp.status_code in REDIRECT_STATUSES:
            findings.append(
                finding(
                    "Medium",
                    "HTTP redirects, but not to HTTPS",
                    f"{http_url} returns {resp.status_code} to "
                    f"{location[:200] or '(no Location header)'}.",
                    "Redirect plain HTTP to the HTTPS version of the same "
                    "URL (301).",
                    "http-redirect-not-https",
                )
            )
        else:
            findings.append(
                finding(
                    "Medium",
                    "HTTP does not redirect to HTTPS",
                    f"{http_url} returns HTTP {resp.status_code} "
                    "without redirecting.",
                    "Add a 301 redirect from http:// to https:// for all "
                    "pages.",
                    "http-no-redirect",
                )
            )
    except requests.RequestException as exc:
        # http:// unreachable while https:// works is actually fine.
        findings.append(
            finding(
                "Info",
                "Plain HTTP unreachable (HTTPS works)",
                f"{http_url} could not be reached: {exc}. "
                "This is fine if the site is HTTPS-only.",
                "No action needed, unless you need HTTP for legacy clients.",
                "http-unreachable-ok",
            )
        )
    return findings
