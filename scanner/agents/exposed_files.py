"""ExposedFilesAgent — passive existence checks for well-known public paths.

Makes ONE HEAD request per path (no body downloaded, no content read):
  /.env, /.git/HEAD, /robots.txt, /sitemap.xml
Reports only whether the resource responds. Never downloads or exploits
content. robots.txt / sitemap.xml are meant to be public (Info when found);
/.env and /.git/HEAD responding with 200 is a serious exposure.
"""

import requests

from .base import finding

PATHS = [
    ("/.env", "Critical", "Exposed .env file", "env-exposed"),
    ("/.git/HEAD", "High", "Exposed .git directory", "git-exposed"),
    ("/robots.txt", "Info", "robots.txt is public", "robots-public"),
    ("/sitemap.xml", "Info", "sitemap.xml is public", "sitemap-public"),
]

TIMEOUT = 10
USER_AGENT = "MakeItSecure/0.1 (passive security audit)"


def _looks_like_fallback(resp, home_response):
    """True when a 200 for a dotfile path is probably the site's own main
    page served for any unknown address (single-page-app fallback), not
    the file itself. Signals: an HTML content type, or a body exactly the
    size of the homepage we already fetched."""
    if resp is None:
        return False
    content_type = (resp.headers.get("Content-Type") or "").lower()
    if content_type.startswith("text/html"):
        return True
    length = resp.headers.get("Content-Length")
    if length and home_response is not None:
        home_length = home_response.headers.get("Content-Length")
        if home_length and length == home_length:
            return True
    return False


def run(ctx):
    findings = []
    base = ctx["base_url"].rstrip("/")
    home_response = ctx.get("response")
    for path, severity, title, code in PATHS:
        url = base + path
        try:
            resp = requests.head(
                url,
                timeout=TIMEOUT,
                allow_redirects=True,
                headers={"User-Agent": USER_AGENT},
            )
            status = resp.status_code
        except requests.RequestException as exc:
            findings.append(
                finding(
                    "Info",
                    f"Could not check {path}",
                    f"HEAD {url} failed: {exc}",
                    "Check the path manually; the server may block HEAD "
                    "requests.",
                    f"{code}-unverified",
                )
            )
            continue
        if status == 200:
            if code in ("env-exposed", "git-exposed"):
                if _looks_like_fallback(resp, home_response):
                    # The server answers 200 with its own main page for
                    # unknown paths — almost certainly a fallback, not the
                    # file. No evidence of exposure means no points: a
                    # "could not confirm" guess must never cost a site 8
                    # points (a Streamlit app once lost 16 points here
                    # for two paths it could never expose).
                    findings.append(
                        finding(
                            "Info",
                            f"Could not confirm {path} exposure",
                            f"HEAD {url} returned HTTP 200, but the "
                            "response looks like the site's main page "
                            "(HTML fallback for unknown paths), not the "
                            "file itself. Content was NOT downloaded.",
                            "Open the address in a browser: if you see "
                            "the site's homepage instead of file contents, "
                            "it is a fallback and nothing is exposed. If "
                            "file contents appear, remove the file from "
                            "the public web root immediately and rotate "
                            "any secrets it contained.",
                            f"{code}-unconfirmed",
                        )
                    )
                else:
                    findings.append(
                        finding(
                            severity,
                            title,
                            f"HEAD {url} returned HTTP 200 — the file is "
                            "publicly reachable. Content was NOT downloaded.",
                            "Remove the file from the public web root "
                            "immediately, rotate any secrets it contained, "
                            "and block access to dotfiles in your web server "
                            "config.",
                            code,
                        )
                    )
            else:
                findings.append(
                    finding(
                        "Info",
                        title,
                        f"HEAD {url} returned HTTP 200 (expected — this "
                        "file is meant to be public).",
                        "No action needed. Review its contents to make sure "
                        "it does not leak staging URLs or admin paths.",
                        f"ok-{code}",
                    )
                )
        else:
            findings.append(
                finding(
                    "Info",
                    f"{path} not publicly exposed",
                    f"HEAD {url} returned HTTP {status}.",
                    "No action needed.",
                    f"ok-{code}-hidden",
                )
            )
    return findings
