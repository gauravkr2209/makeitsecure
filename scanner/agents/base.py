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
