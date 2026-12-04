from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.contrib.auth.models import User
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.crypto import get_random_string
from django.views.decorators.http import require_POST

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
        user=request.user if request.user.is_authenticated else None,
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


# --- Auth (v4): Django built-in auth only. No custom password handling;
# Django hashes passwords with PBKDF2 and never stores them in plain text.


def signup(request):
    """Create an account, then log in and go to the dashboard."""
    if request.user.is_authenticated:
        return redirect("dashboard")
    if request.method == "POST":
        form = UserCreationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, "Account created — welcome to MakeItSecure.")
            return redirect("dashboard")
    else:
        form = UserCreationForm()
    return render(request, "scanner/signup.html", {"form": form})


def login_view(request):
    """Log in with username + password."""
    if request.user.is_authenticated:
        return redirect("dashboard")
    if request.method == "POST":
        form = AuthenticationForm(request, data=request.POST)
        if form.is_valid():
            login(request, form.get_user())
            return redirect(request.GET.get("next") or "dashboard")
    else:
        form = AuthenticationForm(request)
    return render(request, "scanner/login.html", {"form": form})


@require_POST
def logout_view(request):
    """Log out (POST only, so a stray link or image cannot log you out)."""
    logout(request)
    return redirect("home")


@require_POST
def demo_login(request):
    """One-click demo login: log in as the shared demo account instantly.

    No credentials are typed or shown. The demo user is created on first
    use with a random password (direct login as demo needs DEMO_PASSWORD;
    see the seed_demo_user command). The demo account is for trying the
    dashboard — it shares one inbox of example scans, so do not store
    anything private in it.
    """
    user, created = User.objects.get_or_create(
        username="demo",
        defaults={"email": "demo@makeitsecure.demo", "first_name": "Demo"},
    )
    if created:
        user.set_password(get_random_string(16))
        user.save()
    # Authenticate the demo user for this session without a password
    # check: the button itself is the credential, and the account holds
    # only public example scans. Real accounts always go through
    # AuthenticationForm above.
    user.backend = "django.contrib.auth.backends.ModelBackend"
    login(request, user)
    if not user.scans.exists():
        messages.info(
            request,
            "You are in as demo. No example scans yet — run "
            "seed_demo_user once on the server, or scan a site below.",
        )
    return redirect("dashboard")


@login_required
def dashboard(request):
    """My scans: the logged-in user's own scan history."""
    scans = request.user.scans.all()[:20]
    return render(
        request,
        "scanner/dashboard.html",
        {"scans": scans, "scan_count": request.user.scans.count()},
    )
