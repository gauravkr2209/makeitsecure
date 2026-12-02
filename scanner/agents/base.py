"""Shared finding schema for MakeItSecure checker agents.

Every agent returns a list of finding dicts:
    {
        "severity": "Critical" | "High" | "Medium" | "Low" | "Info",
        "title": short human-readable title,
        "evidence": what was actually observed (header value, status code, ...),
        "fix": concrete remediation steps,
        "code": stable machine-readable id (used by the LLM/template layer),
    }
The orchestrator later adds "explanation" and "explanation_source".
"""


def finding(severity, title, evidence, fix, code):
    return {
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "fix": fix,
        "code": code,
    }


# Security headers the scanner cares about, in one place so every agent
# reports the same "what is set vs what is missing" picture.
SECURITY_HEADER_NAMES = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


def header_context(response):
    """One-line evidence context for a fetched response: HTTP status plus
    exactly which of the checked security headers are present. Lets a
    missing-header finding show what IS set, not just what is absent."""
    if response is None:
        return "No response was received."
    headers = {k.lower(): v for k, v in response.headers.items()}
    present = [n for n in SECURITY_HEADER_NAMES if headers.get(n)]
    status = getattr(response, "status_code", "?")
    if present:
        return (
            f"HTTP {status}. Security headers present: "
            f"{', '.join(present)}. "
            f"Not present: "
            f"{', '.join(n for n in SECURITY_HEADER_NAMES if n not in present)}."
        )
    return f"HTTP {status}. None of the checked security headers are present."
