"""Orchestrator — normalises the URL, fetches it once, runs the 6 agents,
scores the findings and attaches explanations.

Scoring (v4): each finding deducts by severity (Critical 25, High 15,
Medium 8, Low 3, Info 0), but the non-Critical deduction of each agent
category is capped (Security Headers 15, Cookies 12, DNS 15, TLS 15,
HTTPS 8, Exposed Files uncapped). Critical findings always count in
full. See calculate_score() for the reasoning.

SAFETY: passive only. One GET to the target URL (10s timeout), one HEAD
per well-known path (in ExposedFilesAgent), one TLS handshake, public DNS
lookups. No port scans, no brute force, no payload injection, no login
attempts, no directory fuzzing, no retries that hammer a site.
"""

from urllib.parse import urlparse

import requests
from django.conf import settings

from . import (
    cookies,
    dns_agent,
    exposed_files,
    https_agent,
    security_headers,
    tls,
)
from .llm import explain_findings

TIMEOUT = 10
USER_AGENT = "MakeItSecure/0.1 (passive security audit)"

SEVERITY_DEDUCTION = {
    "Critical": 25,
    "High": 15,
    "Medium": 8,
    "Low": 3,
    "Info": 0,
}

# v4 precision: deductions are capped per agent category.
#
# Why: five missing headers are one systemic misconfiguration — the
# server simply does not set security headers — not five separate
# vulnerabilities. Charging each one in full let a normal, well-built
# site lose 37 points for headers alone (Mist Gardens scored 63 D for
# missing CSP + X-Frame-Options + X-Content-Type-Options + Referrer +
# Permissions, while its TLS, HTTPS, cookies and exposed-file checks
# were all clean). The cap charges the root cause once, at the weight
# of its single most serious miss.
#
# Critical findings bypass the cap entirely: an exposed .env file,
# an expired certificate, or any other Critical is always charged in
# full, however clean the rest of the site is. Exposed Files has no
# cap for the same reason.
CATEGORY_CAPS = {
    "Security Headers": 15,
    "Cookies": 12,
    "DNS": 15,
    "TLS": 15,
    "HTTPS": 8,
    "Exposed Files": 100,
}


def calculate_score(findings):
    """Score 0-100 with per-category caps.

    Returns (score, breakdown) where breakdown maps each agent name to
    {"uncapped": int, "deducted": int, "cap": int, "critical": int}.
    """
    by_agent = {}
    for f in findings:
        by_agent.setdefault(f.get("agent", ""), []).append(f)
    total_deduction = 0
    breakdown = {}
    for agent, agent_findings in by_agent.items():
        cap = CATEGORY_CAPS.get(agent, 100)
        critical = sum(
            SEVERITY_DEDUCTION.get(f["severity"], 0)
            for f in agent_findings
            if f["severity"] == "Critical"
        )
        non_critical = sum(
            SEVERITY_DEDUCTION.get(f["severity"], 0)
            for f in agent_findings
            if f["severity"] != "Critical"
        )
        capped = min(non_critical, cap)
        breakdown[agent] = {
            "uncapped": non_critical + critical,
            "deducted": capped + critical,
            "cap": cap,
            "critical": critical,
        }
        total_deduction += capped + critical
    score = max(0, min(100, 100 - total_deduction))
    return score, breakdown

AGENTS = [
    ("Security Headers", security_headers.run),
    ("TLS", tls.run),
    ("Cookies", cookies.run),
    ("Exposed Files", exposed_files.run),
    ("DNS", dns_agent.run),
    ("HTTPS", https_agent.run),
]


class ScanError(ValueError):
    """Raised when the URL is invalid or the site cannot be reached at all."""


def normalize_url(raw_url):
    url = (raw_url or "").strip()
    if not url:
        raise ScanError("Please enter a website URL.")
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ScanError("Only http:// and https:// URLs can be scanned.")
    if not parsed.hostname:
        raise ScanError("That URL has no hostname — check it and try again.")
    return url, parsed


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def run_scan(raw_url):
    """Run all agents against raw_url. Returns a report dict."""
    url, parsed = normalize_url(raw_url)

    # Single fetch shared by the header/cookie agents.
    response = None
    fetch_error = None
    try:
        response = requests.get(
            url,
            timeout=TIMEOUT,
            allow_redirects=True,
            headers={"User-Agent": USER_AGENT},
        )
    except requests.RequestException as exc:
        fetch_error = str(exc)

    if response is None:
        # The site was never fetched. Scoring it anyway would hand out a
        # grade for a site never seen (a timeout once produced a "B" with
        # findings whose evidence literally said no response was
        # received). Fail loudly instead; the view shows this as an error.
        raise ScanError(
            f"Could not reach {url}: {fetch_error or 'unknown error'}"
        )

    # Precision: agents test what the visitor actually lands on, not the
    # address typed in. A http:// URL that redirects to HTTPS must be
    # scored as an HTTPS site; a redirect to www. must be checked on www.
    if response is not None:
        final_url = response.url
    else:
        final_url = url
    final_parsed = urlparse(final_url)
    host = final_parsed.hostname or parsed.hostname
    scheme = final_parsed.scheme or parsed.scheme
    base_url = f"{scheme}://{host}"
    if final_parsed.port:
        base_url += f":{final_parsed.port}"

    ctx = {
        "url": url,
        "input_url": url,
        "base_url": base_url,
        "final_url": final_url,
        "host": host,
        "scheme": scheme,
        "response": response,
        "error": fetch_error,
    }

    findings = []
    for _name, agent_run in AGENTS:
        try:
            agent_findings = agent_run(ctx)
        except Exception as exc:  # one agent failing must not kill the scan
            agent_findings = [
                {
                    "severity": "Info",
                    "title": f"{_name} agent error",
                    "evidence": f"The {_name} check failed: {exc}",
                    "fix": "Re-run the scan; if it persists, the check "
                    "may not support this site.",
                    "code": "agent-error",
                }
            ]
        for f in agent_findings:
            f["agent"] = _name
        findings.extend(agent_findings)

    score, score_breakdown = calculate_score(findings)

    # Explanations: Gemini, then Nebius, else built-in templates.
    # explain_findings returns the provider that actually wrote them,
    # so the source is stored honestly per finding.
    api_key = getattr(settings, "GEMINI_API_KEY", "") or ""
    explanations, ai_used, source = explain_findings(findings, url, api_key)
    for f in findings:
        f["explanation"] = explanations.get(f["code"], "")
        f["explanation_source"] = source

    return {
        "url": url,
        "final_url": ctx["final_url"],
        "host": host,
        "score": score,
        "grade": grade_for(score),
        "findings": findings,
        "ai_explanations": ai_used,
        "score_breakdown": score_breakdown,
    }
