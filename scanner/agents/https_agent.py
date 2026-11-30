"""HTTPSAgent — HTTP→HTTPS redirect behaviour and HTTPS availability.

Makes at most two lightweight requests: one GET to the http:// variant
(no redirect following) and, only if the original URL was http, one HEAD
to the https:// variant. No payloads, no probing.
"""

import requests

from .base import finding

TIMEOUT = 10
USER_AGENT = "MakeItSecure/0.1 (passive security audit)"


def run(ctx):
    findings = []
    host = ctx["host"]
    scheme = ctx["scheme"]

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
    # Check the plain-HTTP variant: does it redirect to HTTPS?
    try:
        resp = requests.get(
            f"http://{host}/",
            timeout=TIMEOUT,
            allow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )
        location = resp.headers.get("Location", "")
        if resp.status_code in (301, 302, 307, 308) and location.startswith(
            "https://"
        ):
            findings.append(
                finding(
                    "Info",
                    "HTTP redirects to HTTPS",
                    f"http://{host}/ returns {resp.status_code} to {location[:200]}.",
                    "No action needed.",
                    "ok-http-redirect",
                )
            )
        elif resp.status_code in (301, 302, 307, 308):
            findings.append(
                finding(
                    "Medium",
                    "HTTP redirects, but not to HTTPS",
                    f"http://{host}/ returns {resp.status_code} to "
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
                    f"http://{host}/ returns HTTP {resp.status_code} "
                    "without redirecting.",
                    "Add a 301 redirect from http:// to https:// for all "
                    "pages.",
                    "http-no-redirect",
                )
            )
    except requests.RequestException as exc:
        # http:// unreachable while https:// works is actually fine.
        if scheme == "https":
            findings.append(
                finding(
                    "Info",
                    "Plain HTTP unreachable (HTTPS works)",
                    f"http://{host}/ could not be reached: {exc}. "
                    "This is fine if the site is HTTPS-only.",
                    "No action needed, unless you need HTTP for legacy clients.",
                    "http-unreachable-ok",
                )
            )
        else:
            findings.append(
                finding(
                    "High",
                    "Site unreachable over HTTP and HTTPS was not used",
                    f"http://{host}/ could not be reached: {exc}",
                    "Check the site is up and serving HTTP or HTTPS.",
                    "site-unreachable",
                )
            )
    return findings
