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


def run(ctx):
    findings = []
    base = ctx["base_url"].rstrip("/")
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
