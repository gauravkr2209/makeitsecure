import ipaddress
import json
import socket
from urllib.parse import urlparse

from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.contrib.auth.models import User
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.crypto import get_random_string
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from .advisor import answer_question, build_action_plan, generate_brief
from .agents.orchestrator import ScanError, run_scan
from .models import Finding, Scan

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

# Scan.url / Scan.final_url are URLField(max_length=500). Reject over-long
# input up front instead of letting the database raise on save.
MAX_SCAN_URL_LENGTH = 450

SITE_URL = "https://makeitsecure.onrender.com"


def _host_is_private(url):
    """True if the URL points at a non-public host.

    The scanner fetches whatever URL a visitor types, from Render's
    network — without this check it could be used to probe internal
    addresses (localhost, 127.0.0.1, 10.x, 192.168.x, 169.254.169.254
    cloud metadata, …). A URL is rejected when its host is an IP literal
    that is not globally routable, when it carries userinfo credentials,
    or when it resolves (via DNS) only to non-global addresses. If the
    host cannot be resolved at all here, return False — the fetch itself
    will then fail with a ScanError, so nothing is silently allowed
    through. Note this guards the entry point, not DNS rebinding
    (TOCTOU): a full fix would re-validate the resolved IP at connect
    time, which requests does not expose.
    """
    parsed = urlparse(url)
    if parsed.username or parsed.password:
        return True
    host = parsed.hostname or ""
    try:
        ip = ipaddress.ip_address(host)
        return not ip.is_global
    except ValueError:
        pass  # hostname, not an IP literal — resolve it below
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, OSError):
        return False
    ips = []
    for _fam, _type, _proto, _canon, sockaddr in infos:
        try:
            ips.append(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue
    if not ips:
        return False
    return all(not ip.is_global for ip in ips)


def _scan_error_response(request, message):
    """Re-render home with an error and the recent scans list."""
    return render(
        request,
        "scanner/home.html",
        {"error": message, "recent_scans": Scan.objects.all()[:5]},
    )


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
        return _scan_error_response(request, "Please enter a website URL to scan.")
    if len(url) > MAX_SCAN_URL_LENGTH:
        return _scan_error_response(
            request,
            "That URL is too long to scan — please use a shorter address.",
        )
    if _host_is_private(url):
        return _scan_error_response(
            request,
            "That address is not a public website — private and internal "
            "addresses cannot be scanned.",
        )
    try:
        report = run_scan(url)
    except ScanError as exc:
        return _scan_error_response(request, str(exc))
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
    # Fetch the findings once — the old code called
    # scan.findings.all() three separate times (grouping, counts,
    # per-agent summary), one query per call.
    all_findings = list(scan.findings.all())
    grouped = {sev: [] for sev in SEVERITY_ORDER}
    for finding in all_findings:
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
        agent_findings = [f for f in all_findings if f.agent == name]
        if not agent_findings:
            continue
        issues = sum(1 for f in agent_findings if f.severity != "Info")
        agent_summary.append(
            {"name": name, "issues": issues, "total": len(agent_findings)}
        )
    # Advisor: the first issue to fix, for the suggested questions.
    advisor_top = next(
        (f for f in all_findings if f.severity != "Info"), None
    )
    return render(
        request,
        "scanner/results.html",
        {
            "scan": scan,
            "grouped": grouped,
            "counts": counts,
            "agent_summary": agent_summary,
            "advisor_top": advisor_top,
        },
    )


def report(request, scan_id):
    """Download the scan report as a PDF document."""
    scan = get_object_or_404(Scan, id=scan_id)
    from .pdf_report import build_report_pdf

    pdf_bytes = build_report_pdf(scan)
    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    response["Content-Disposition"] = (
        f'attachment; filename="makeitsecure-report-{scan.id}.pdf"'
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
            # Never trust ?next= blindly: redirect() to a user-supplied
            # absolute URL would be an open redirect (phishing). Only
            # follow it when it is a safe relative path on this host.
            next_url = request.GET.get("next") or ""
            if next_url and url_has_allowed_host_and_scheme(
                next_url, allowed_hosts={request.get_host()}
            ):
                return redirect(next_url)
            return redirect("dashboard")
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


@login_required
@require_POST
def delete_scan(request, scan_id):
    """Delete one of your own scans (POST only, CSRF-protected).

    Only the scan's owner can delete it: another user's scan, or an
    anonymous scan (user is None), returns 403. Findings cascade-delete
    with the scan (Finding.scan is CASCADE). After deleting, go back to
    the dashboard with a confirmation message.
    """
    scan = get_object_or_404(Scan, id=scan_id)
    if scan.user_id != request.user.id:
        return HttpResponse(status=403)
    url = scan.url
    scan.delete()
    messages.success(request, f"Deleted the scan of {url}.")
    return redirect("dashboard")


# --- Technical SEO (v8): robots.txt + sitemap.xml. ---
# Results (/results/<id>/), reports, the dashboard and the admin are
# per-scan / per-user pages with no search value — and scan URLs are
# user-supplied, so they must never be indexed. Only the public pages
# are listed in the sitemap: home, login, signup.


def robots_txt(request):
    """robots.txt: let crawlers read the public pages, keep them out of
    per-scan and per-user pages."""
    lines = [
        "User-agent: *",
        "Allow: /",
        "Disallow: /admin/",
        "Disallow: /dashboard/",
        "Disallow: /results/",
        "Disallow: /report/",
        "Disallow: /scan/",
        "Disallow: /logout/",
        "Disallow: /demo-login/",
        f"Sitemap: {SITE_URL}/sitemap.xml",
        "",
    ]
    return HttpResponse("\n".join(lines), content_type="text/plain")


def sitemap_xml(request):
    """Minimal sitemap: the three public pages only."""
    urls = ["", "login/", "signup/"]
    items = "".join(
        f"  <url><loc>{SITE_URL}/{path}</loc></url>\n" for path in urls
    )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{items}</urlset>\n"
    )
    return HttpResponse(xml, content_type="application/xml")


# --- AI advisor: action plan + Q&A grounded in one scan. ---
# POST-only JSON endpoint, no history stored. See scanner/advisor.py:
# the plan steps are built from this scan's findings, the overview
# paragraph may be written by a live LLM (labelled honestly), and Q&A
# answers come only from this scan. Questions are capped at 500 chars
# and never logged or saved.


@require_POST
def advisor(request, scan_id):
    """JSON endpoint for the results-page AI advisor."""
    scan = get_object_or_404(Scan, id=scan_id)
    try:
        payload = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return JsonResponse({"error": "Invalid request."}, status=400)
    action = payload.get("action")
    if action == "plan":
        plan = build_action_plan(scan)
        brief, brief_source = generate_brief(scan)
        return JsonResponse(
            {
                "ok": True,
                "plan": plan,
                "brief": brief,
                "brief_source": brief_source,
                "score": scan.score,
                "grade": scan.grade,
                "url": scan.url,
            }
        )
    if action == "ask":
        question = (payload.get("question") or "").strip()
        if not question:
            return JsonResponse(
                {"error": "Ask a question about your results."}, status=400
            )
        if len(question) > 500:
            return JsonResponse(
                {"error": "Please keep your question under 500 characters."},
                status=400,
            )
        answer, source = answer_question(scan, question)
        return JsonResponse({"ok": True, "answer": answer, "source": source})
    return JsonResponse({"error": "Unknown action."}, status=400)
