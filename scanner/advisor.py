"""AI security advisor — a grounded action plan + Q&A for one scan.

Design (accuracy first, per Cel's rule that every reported detail must
be correct):
- Everything the advisor says comes from the scan's own findings
  (title / severity / agent / fix / explanation). It never invents
  issues, scores or fixes, and never mentions a finding that is not
  in this scan.
- The action-plan steps are always built deterministically from the
  findings. A live LLM is only ever asked to write a short overview
  paragraph, and its text is validated (no invented score, no severity
  the scan does not have) before it is shown. If no live model
  responds, the overview is a template built from the same data and
  labelled "template" — never presented as AI.
- Q&A answers are rule-based from the scan data. A live LLM may draft
  an answer, but only if it passes the same validation; otherwise the
  rule-based answer is used. No question or answer is stored anywhere
  (stateless, per request), and no evidence values are ever sent to an
  LLM — only finding titles, severities, agents and fixes.
"""

import re

from .agents.llm import generate_text

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

# Rough effort hints by agent. Generic operational guidance only — the
# actual fix steps always come from the finding itself.
EFFORT_BY_AGENT = {
    "Security Headers": "Server or hosting settings — usually a few minutes",
    "TLS": "Hosting or certificate settings — usually a few minutes",
    "Cookies": "App settings — usually a few minutes",
    "Exposed Files": "Remove or block the file now — urgent if Critical",
    "DNS": "DNS panel — minutes to set, up to a day to spread worldwide",
    "HTTPS": "Server settings — usually a few minutes",
}

# Keywords that map a question onto findings. Codes ending in "-host"
# (v7: platform-controlled headers) match the same keywords.
KEYWORDS = {
    "csp": ["csp", "content security", "content-security", "script"],
    "xfo": ["x-frame", "xfo", "clickjack", "frame", "framing"],
    "xcto": ["nosniff", "x-content", "xcto", "sniff", "mime"],
    "referrer": ["referrer", "referer"],
    "permissions": ["permissions", "camera", "microphone", "location", "geolocation"],
    "hsts": ["hsts"],
    "https": ["https", "http", "redirect", "encryption", "encrypted", "ssl"],
    "tls": ["tls", "certificate", "cert", "ssl", "expiry", "expire", "renew"],
    "cookie": ["cookie", "cookies", "httponly", "samesite", "secure flag"],
    "env": [".env", "env file", "secrets", "password"],
    "git": [".git", "git", "source code", "source history"],
    "spf": ["spf", "email", "spoof", "phishing", "mail"],
    "dmarc": ["dmarc", "email", "mail"],
    "dns": ["dns", "domain", "resolve", "mx"],
}


def _findings(scan):
    """Scan findings as plain dicts, in severity then agent order."""
    items = [
        {
            "code": f.code or "",
            "severity": f.severity,
            "agent": f.agent or "",
            "title": f.title,
            "evidence": f.evidence or "",
            "fix": f.fix or "",
            "explanation": f.explanation or "",
        }
        for f in scan.findings.all()
    ]
    items.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["agent"]))
    return items


def _counts(findings):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def _issues(findings):
    return [f for f in findings if f["severity"] != "Info"]


def _base_code(code):
    """Strip the v7 '-host' suffix so keyword matching still works."""
    return code[:-5] if code.endswith("-host") else code


def _finding_keywords(finding):
    code = _base_code(finding["code"]).lower()
    words = set()
    for key, terms in KEYWORDS.items():
        if key in code:
            words.update(terms)
    title = finding["title"].lower()
    for word in re.findall(r"[a-z][a-z\-]{2,}", title):
        words.add(word)
    words.add(finding["agent"].lower())
    return words


# ---------------------------------------------------------------- plan --

def build_action_plan(scan):
    """Deterministic action plan from the scan's findings.

    Steps are the real issues, ordered by severity, grouped into
    phases. Nothing here is written by an LLM, so nothing can be
    invented. Returns a JSON-safe dict.
    """
    findings = _findings(scan)
    counts = _counts(findings)
    issues = _issues(findings)
    passing = [f for f in findings if f["severity"] == "Info"]

    phases = {"Fix first": [], "Fix next": [], "Polish": []}
    for i, f in enumerate(issues, start=1):
        phase = (
            "Fix first"
            if f["severity"] in ("Critical", "High")
            else "Fix next"
            if f["severity"] == "Medium"
            else "Polish"
        )
        phases[phase].append(
            {
                "n": i,
                "severity": f["severity"],
                "agent": f["agent"],
                "title": f["title"],
                "why": f["explanation"]
                or "Follow the fix steps below to resolve it.",
                "fix": f["fix"],
                "effort": EFFORT_BY_AGENT.get(
                    f["agent"], "Follow the fix steps below"
                ),
                "code": f["code"],
            }
        )
    phase_list = [
        {"title": title, "steps": steps}
        for title, steps in phases.items()
        if steps
    ]

    if issues:
        top = issues[0]
        overview = (
            f"Your site scored {scan.score}/100 (grade {scan.grade}). "
            f"This scan found {len(issues)} issue"
            f"{'s' if len(issues) != 1 else ''} to fix"
            f" ({counts['Critical']} Critical, {counts['High']} High, "
            f"{counts['Medium']} Medium, {counts['Low']} Low) and "
            f"{len(passing)} check{'s' if len(passing) != 1 else ''} "
            f"already passing. Start with the most serious one: "
            f"{top['title']} ({top['severity']})."
        )
    else:
        overview = (
            f"Your site scored {scan.score}/100 (grade {scan.grade}) "
            f"with nothing to fix — every check in this scan passed. "
            f"Keep the protections you have and re-scan after any "
            f"change to the site."
        )

    return {
        "overview": overview,
        "total_issues": len(issues),
        "counts": counts,
        "phases": phase_list,
        "already_good": [
            {"title": f["title"], "agent": f["agent"]} for f in passing
        ],
    }


# ------------------------------------------------------- LLM brief ----

def _brief_prompt(scan, findings):
    issues = _issues(findings)
    lines = [
        f"- [{f['severity']}] {f['title']}: {f['fix'][:200]}" for f in issues
    ]
    body = "\n".join(lines) if lines else "- No issues found: every check passed."
    return (
        "You are a web security advisor. Write a short plain-language "
        "brief (3-5 sentences) for a website owner who is not a security "
        "expert, based ONLY on the scan findings listed below. Do not "
        "invent any other issue, score, or fix. Do not mention any "
        "finding that is not listed. End with the single most important "
        "next step.\n\n"
        f"Website: {scan.url}\n"
        f"Score: {scan.score}/100 (grade {scan.grade})\n"
        f"Findings:\n{body}"
    )


def _brief_is_valid(text, scan, findings):
    """Reject LLM text that contradicts the scan. Cheap, strict checks."""
    if not text or len(text) > 1200:
        return False
    # No invented score.
    for m in re.findall(r"(\d{1,3})\s*/\s*100", text):
        if int(m) != scan.score:
            return False
    counts = _counts(findings)
    lowered = text.lower()
    # No severity the scan does not have.
    if "critical" in lowered and counts["Critical"] == 0:
        return False
    if re.search(r"\bhigh\b", lowered) and counts["High"] == 0:
        return False
    return True


def _template_brief(scan, findings):
    """Overview built from the scan data. Labelled 'template', never AI."""
    issues = _issues(findings)
    passing = [f for f in findings if f["severity"] == "Info"]
    if not issues:
        return (
            f"{scan.url} scored {scan.score}/100 (grade {scan.grade}) "
            f"with nothing to fix — all {len(passing)} checks passed. "
            f"Your next step is simply to keep these protections in place "
            f"and re-scan after any change to the site."
        )
    top = issues[0]
    return (
        f"{scan.url} scored {scan.score}/100 (grade {scan.grade}) with "
        f"{len(issues)} issue{'s' if len(issues) != 1 else ''} to fix. "
        f"The most important is {top['title']} ({top['severity']}): "
        f"{top['fix']} "
        f"Fix the {len([f for f in issues if f['severity'] in ('Critical', 'High')])} "
        f"Critical and High issues first, then work down the list — "
        f"{len(passing)} checks are already passing."
    )


def generate_brief(scan):
    """Return (brief_text, source) where source is gemini/nebius/template.

    Tries a live model for the overview paragraph only; the plan steps
    themselves always come from build_action_plan. Any failure or
    failed validation falls back to the template brief, honestly
    labelled.
    """
    findings = _findings(scan)
    text, source = generate_text(_brief_prompt(scan, findings))
    if text and _brief_is_valid(text, scan, findings):
        return text, source
    return _template_brief(scan, findings), "template"


# ------------------------------------------------------------ Q&A -----

def _match_findings(question, findings):
    """Rank non-Info findings by keyword overlap with the question."""
    q = question.lower()
    scored = []
    for f in _issues(findings):
        hits = sum(1 for kw in _finding_keywords(f) if kw in q)
        if hits:
            scored.append((hits, SEVERITY_RANK.get(f["severity"], 9), f))
    scored.sort(key=lambda t: (-t[0], t[1]))
    return [f for _hits, _rank, f in scored]


def _score_answer(scan, counts):
    issues = sum(
        counts[s] for s in ("Critical", "High", "Medium", "Low")
    )
    if issues == 0:
        return (
            f"Your site scored {scan.score}/100 (grade {scan.grade}) — "
            f"that is an excellent result. Every check in this scan "
            f"passed, so there is nothing to fix right now."
        )
    return (
        f"Your site scored {scan.score}/100 (grade {scan.grade}). "
        f"That means {issues} issue{'s' if issues != 1 else ''} "
        f"need{'s' if issues == 1 else ''} fixing: "
        f"{counts['Critical']} Critical, {counts['High']} High, "
        f"{counts['Medium']} Medium and {counts['Low']} Low. "
        f"Fix the Critical and High ones first — they are the ones an "
        f"attacker could actually use."
    )


def _rule_answer(scan, findings, question):
    """Deterministic answer built only from this scan's data."""
    q = question.lower()
    counts = _counts(findings)
    issues = _issues(findings)

    if any(p in q for p in ("fix first", "where do i start", "what should i fix", "priority", "most important", "start with")):
        if not issues:
            return (
                "Nothing to fix first — every check in this scan passed. "
                "Your site is in good shape."
            )
        top = issues[0]
        return (
            f"Fix this first: {top['title']} ({top['severity']}). "
            f"{top['explanation'] or ''} {top['fix']}"
        ).strip()

    if any(p in q for p in ("score", "grade", "how good", "how bad", "what does my score mean", "is my site secure", "is it safe")):
        return _score_answer(scan, counts)

    if any(p in q for p in ("already good", "already pass", "what is fine", "what is good", "what passed", "what works", "what is ok", "what is okay")):
        passing = [f for f in findings if f["severity"] == "Info"]
        if not passing:
            return "Nothing in this scan passed cleanly — every check found something to fix."
        names = "; ".join(f["title"] for f in passing[:6])
        more = f" and {len(passing) - 6} more" if len(passing) > 6 else ""
        return f"Already good: {names}{more}."

    if any(p in q for p in ("how long", "how much time", "how long will", "effort")):
        if not issues:
            return "No fixes are needed, so no time is needed either."
        return (
            "Most fixes here are small: header and cookie fixes are "
            "usually a few minutes in your server or app settings, DNS "
            "changes take minutes to set and up to a day to spread. "
            "Start with the Critical and High items in the action plan "
            "above — those are the ones worth doing today."
        )

    if any(p in q for p in ("download", "report", "pdf", "document")):
        return (
            "Use the “Download report (PDF)” button above the findings — "
            "it gives you the full report for this scan as a document."
        )

    if any(p in q for p in ("scan again", "rescan", "re-scan", "check again")):
        return (
            "Fix the items in the action plan first, then scan the site "
            "again from the home page — a fresh scan will show your new "
            "score."
        )

    matched = _match_findings(question, findings)
    if matched:
        f = matched[0]
        extra = ""
        if len(matched) > 1:
            extra = (
                f" Related: {'; '.join(m['title'] for m in matched[1:3])}."
            )
        return (
            f"{f['title']} ({f['severity']}). "
            f"{f['explanation'] or ''} {f['fix']}{extra}"
        ).strip()

    # The question is about a real topic, but this scan found no issue
    # there — say so using the passing check itself, never inventing.
    for group, terms in KEYWORDS.items():
        if any(t in q for t in terms):
            passing = [
                f
                for f in findings
                if f["severity"] == "Info"
                and (
                    group in _base_code(f["code"]).lower()
                    or group in f["agent"].lower()
                )
            ]
            if passing:
                f = passing[0]
                return (
                    f"Good news — no {group} issue in this scan: "
                    f"{f['title']}. {f['explanation'] or ''}"
                ).strip()
            return (
                f"This scan found no {group} issue, so there is nothing "
                f"to fix on that front."
            )

    # Honest boundary: only this scan, nothing invented.
    suggestions = []
    if issues:
        suggestions.append("What should I fix first?")
        suggestions.append(f"What does “{issues[0]['title']}” mean?")
    suggestions.append("What is already good?")
    return (
        f"I can only answer from this scan of {scan.url} "
        f"({scan.score}/100, grade {scan.grade}). Try asking about one "
        f"of its findings — for example: “{'” or “'.join(suggestions)}”."
    )


def _qa_prompt(scan, findings, question):
    issues = _issues(findings)
    lines = [
        f"- [{f['severity']}] {f['title']}: {f['fix'][:200]}" for f in issues
    ]
    body = "\n".join(lines) if lines else "- No issues found: every check passed."
    return (
        "You are a web security advisor answering a website owner. "
        "Answer ONLY from the scan findings below. If the question is "
        "not about these findings, say you can only answer from this "
        "scan. Never invent issues, scores, or fixes. Answer in at most "
        "4 plain-language sentences.\n\n"
        f"Website: {scan.url}\n"
        f"Score: {scan.score}/100 (grade {scan.grade})\n"
        f"Findings:\n{body}\n\n"
        f"Question: {question}"
    )


def _qa_is_valid(text, scan, findings):
    """Same strict checks as the brief, plus: an LLM answer must either
    name a real finding from this scan or clearly say it cannot answer
    from this scan — otherwise it may be inventing."""
    if not text or len(text) > 900:
        return False
    if not _brief_is_valid(text, scan, findings):
        return False
    lowered = text.lower()
    if "only answer from this scan" in lowered or "not in this scan" in lowered or "can't answer" in lowered or "cannot answer" in lowered:
        return True
    titles = [f["title"].lower() for f in findings]
    return any(t in lowered for t in titles if len(t) > 8)


def answer_question(scan, question):
    """Return (answer_text, source).

    Tries a live model first (strict prompt + validation); on any
    failure or failed validation, the rule-based answer from the scan
    data is used. Source is 'gemini', 'nebius', or 'scan' (rule-based
    from this scan's findings — labelled as such in the UI).
    """
    findings = _findings(scan)
    text, source = generate_text(_qa_prompt(scan, findings, question))
    if text and _qa_is_valid(text, scan, findings):
        return text, source
    return _rule_answer(scan, findings, question), "scan"
