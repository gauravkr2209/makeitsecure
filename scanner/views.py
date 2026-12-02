from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render

from .agents.orchestrator import ScanError, run_scan
from .models import Finding, Scan

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def home(request):
    """Home page with the URL form and recent scan history."""
    recent_scans = Scan.objects.all()[:5]
    return render(request, "scanner/home.html", {"recent_scans": recent_scans})


def start_scan(request):
    """Run the orchestrator synchronously and save the report (MVP: ~10–20s)."""
    if request.method != "POST":
        return redirect("home")
    url = (request.POST.get("url") or "").strip()
    if not url:
        return render(
            request,
            "scanner/home.html",
            {
                "error": "Please enter a website URL to scan.",
                "recent_scans": Scan.objects.all()[:5],
            },
        )
    try:
        report = run_scan(url)
    except ScanError as exc:
        return render(
            request,
            "scanner/home.html",
            {
                "error": str(exc),
                "recent_scans": Scan.objects.all()[:5],
            },
        )
    scan = Scan.objects.create(
        url=report["url"],
        final_url=report["final_url"],
        score=report["score"],
        grade=report["grade"],
        ai_explanations=report["ai_explanations"],
    )
    for f in report["findings"]:
        Finding.objects.create(
            scan=scan,
            severity=f["severity"],
            title=f["title"],
            evidence=f["evidence"],
            fix=f["fix"],
            code=f.get("code", ""),
            agent=f.get("agent", ""),
            explanation=f.get("explanation", ""),
            explanation_source=f.get("explanation_source", "template"),
        )
    return redirect("results", scan_id=scan.id)


def results(request, scan_id):
    """Results page: score + grade, findings grouped by severity."""
    scan = get_object_or_404(Scan, id=scan_id)
    grouped = {sev: [] for sev in SEVERITY_ORDER}
    for finding in scan.findings.all():
        grouped.setdefault(finding.severity, []).append(finding)
    counts = {sev: len(grouped[sev]) for sev in SEVERITY_ORDER}
    # Per-agent summary: issues = non-Info findings per agent.
    agent_order = [
        "Security Headers",
        "TLS",
        "Cookies",
        "Exposed Files",
        "DNS",
        "HTTPS",
    ]
    agent_summary = []
    for name in agent_order:
        agent_findings = [f for f in scan.findings.all() if f.agent == name]
        if not agent_findings:
            continue
        issues = sum(1 for f in agent_findings if f.severity != "Info")
        agent_summary.append(
            {"name": name, "issues": issues, "total": len(agent_findings)}
        )
    return render(
        request,
        "scanner/results.html",
        {
            "scan": scan,
            "grouped": grouped,
            "counts": counts,
            "agent_summary": agent_summary,
        },
    )


def report(request, scan_id):
    """Download the scan report as Markdown."""
    scan = get_object_or_404(Scan, id=scan_id)
    lines = [
        f"# MakeItSecure — Security Audit Report",
        "",
        f"**URL:** {scan.url}",
    ]
    if scan.final_url and scan.final_url != scan.url:
        lines.append(f"**Final URL (after redirects):** {scan.final_url}")
    lines += [
        f"**Score:** {scan.score}/100 (Grade {scan.grade})",
        f"**Scanned:** {scan.created_at:%Y-%m-%d %H:%M %Z}",
        f"**Explanations:** {'AI explanations' if scan.ai_explanations else 'built-in guidance'}",
        "",
        "> Passive checks only. Scan only sites you own or have permission to test.",
        "",
    ]
    for sev in SEVERITY_ORDER:
        findings = [f for f in scan.findings.all() if f.severity == sev]
        if not findings:
            continue
        lines.append(f"## {sev} ({len(findings)})")
        lines.append("")
        for f in findings:
            lines.append(f"### {f.title}")
            lines.append("")
            lines.append(f"**Evidence:** {f.evidence}")
            lines.append("")
            if f.explanation:
                lines.append(f"**What this means:** {f.explanation}")
                lines.append("")
            lines.append(f"**How to fix:** {f.fix}")
            lines.append("")
    md = "\n".join(lines)
    response = HttpResponse(md, content_type="text/markdown")
    response["Content-Disposition"] = (
        f'attachment; filename="makeitsecure-report-{scan.id}.md"'
    )
    return response
