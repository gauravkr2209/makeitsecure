"""DNSAgent — public DNS records via dnspython (read-only lookups).

Checks A/AAAA, MX, SPF (TXT) and DMARC (_dmarc TXT). No requests to the
target site itself.

Environment note: on networks where outbound UDP/53 is blocked, no DNS
server can answer. In that case the agent falls back to the system
resolver (socket.getaddrinfo) for A/AAAA existence, and reports SPF/DMARC/
MX as unverifiable (Info) instead of falsely claiming the records are
missing — a scanner-environment limit must never be scored as a site flaw.
"""

import socket

import dns.resolver

from .base import finding

PUBLIC_RESOLVERS = ["8.8.8.8", "1.1.1.1"]

# App-hosting platforms: a project hosted on one of these subdomains does
# not do email from the subdomain — mail authentication (SPF/DMARC) lives
# on the project's own domain, if it has one. Penalising the subdomain
# for missing records is a false deduction (a *.vercel.app site once lost
# 16 points for this).
HOSTING_SUFFIXES = (
    "vercel.app",
    "netlify.app",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "pages.dev",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "onrender.com",
    "streamlit.app",
    "pythonanywhere.com",
    "repl.co",
    "glitch.me",
    "surge.sh",
    "amplifyapp.com",
    "s3.amazonaws.com",
    "cloudfront.net",
)


def is_hosting_subdomain(host):
    """True when host is a subdomain of a known app-hosting platform
    (host itself is not the platform domain)."""
    host = (host or "").lower().rstrip(".")
    return any(
        host != suffix and host.endswith("." + suffix)
        for suffix in HOSTING_SUFFIXES
    )


class DNSUnavailable(Exception):
    """No DNS server could answer at all (environment limit)."""


def _make_resolver(nameservers=None):
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 8
    if nameservers:
        resolver.nameservers = nameservers
    return resolver


def _query(resolver, host, rtype):
    """Return answer strings, [] for a definitive no-answer, or raise
    DNSUnavailable when the server itself cannot be reached."""
    try:
        answers = resolver.resolve(host, rtype, lifetime=8)
        return [a.to_text() for a in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout):
        raise DNSUnavailable(f"{host} {rtype}")


def _query_with_fallback(host, rtype):
    """Try the system resolver, then public resolvers. Returns
    (answers, available_bool)."""
    resolvers = [_make_resolver()] + [
        _make_resolver([ns]) for ns in PUBLIC_RESOLVERS
    ]
    last_error = None
    for resolver in resolvers:
        try:
            return _query(resolver, host, rtype), True
        except DNSUnavailable as exc:
            last_error = exc
            continue
    raise DNSUnavailable(str(last_error or f"{host} {rtype}"))


def _system_resolves(host):
    try:
        socket.getaddrinfo(host, 443)
        return True
    except (socket.gaierror, OSError):
        return False


def run(ctx):
    findings = []
    host = ctx["host"]

    try:
        a_records, _ = _query_with_fallback(host, "A")
        aaaa_records, _ = _query_with_fallback(host, "AAAA")
        dns_available = True
    except DNSUnavailable:
        a_records, aaaa_records = [], []
        dns_available = False

    if a_records or aaaa_records:
        findings.append(
            finding(
                "Info",
                "DNS resolves",
                f"A: {', '.join(a_records) or 'none'}; "
                f"AAAA: {', '.join(aaaa_records) or 'none'}.",
                "No action needed.",
                "ok-dns-resolves",
            )
        )
    elif not dns_available and _system_resolves(host):
        findings.append(
            finding(
                "Info",
                "DNS resolves (via system resolver)",
                f"{host} resolves via the system resolver, but direct DNS "
                "queries (UDP/53) are blocked from this environment, so "
                "record details could not be read.",
                "No action needed for resolution. Re-run from an open "
                "network for full DNS detail.",
                "ok-dns-system-resolver",
            )
        )
    else:
        findings.append(
            finding(
                "High",
                "Domain does not resolve",
                f"No A or AAAA records found for {host}.",
                "Fix the domain's DNS records — the site is unreachable "
                "by hostname.",
                "dns-no-resolve",
            )
        )
        return findings  # no point checking mail records for a dead domain

    if not dns_available:
        # A/AAAA proven via the system resolver, but TXT/MX need DNS.
        for title, code in [
            ("MX records", "mx-unverifiable"),
            ("SPF record", "spf-unverifiable"),
            ("DMARC record", "dmarc-unverifiable"),
        ]:
            findings.append(
                finding(
                    "Info",
                    f"{title} could not be verified here",
                    f"Direct DNS queries (UDP/53) are blocked from this "
                    f"environment, so {title.lower()} could not be checked.",
                    "Re-run the scan from an open network to verify this record.",
                    code,
                )
            )
        return findings

    mx_records, _ = _query_with_fallback(host, "MX")
    if mx_records:
        findings.append(
            finding(
                "Info",
                "MX records present",
                f"MX: {', '.join(mx_records)}.",
                "No action needed.",
                "ok-mx",
            )
        )
    else:
        findings.append(
            finding(
                "Info",
                "No MX records",
                f"{host} publishes no MX records (no inbound mail).",
                "Only a problem if the domain should receive email; "
                "otherwise no action needed.",
                "no-mx",
            )
        )

    txt_records, _ = _query_with_fallback(host, "TXT")
    spf = [t for t in txt_records if "v=spf1" in t]
    if spf:
        findings.append(
            finding(
                "Info",
                "SPF record present",
                f"SPF: {spf[0][:200]}",
                "No action needed. Use `-all` (hard fail) instead of "
                "`~all` if you have not already.",
                "ok-spf",
            )
        )
    elif is_hosting_subdomain(host):
        findings.append(
            finding(
                "Info",
                "SPF record not applicable here",
                f"{host} is a subdomain of an app-hosting platform, so "
                "it does not send mail from this address — email "
                "authentication lives on the project's own domain.",
                "No action needed. If the project gets its own domain, "
                "publish an SPF record for it.",
                "spf-not-applicable",
            )
        )
    else:
        findings.append(
            finding(
                "Medium",
                "Missing SPF record",
                f"No TXT record containing v=spf1 found for {host}.",
                "Publish an SPF TXT record, e.g. "
                "`v=spf1 include:_spf.google.com -all` (adapted to your "
                "mail provider), so others cannot spoof mail from your domain.",
                "missing-spf",
            )
        )

    dmarc, _ = _query_with_fallback(f"_dmarc.{host}", "TXT")
    dmarc_records = [t for t in dmarc if "v=DMARC1" in t]
    if dmarc_records:
        findings.append(
            finding(
                "Info",
                "DMARC record present",
                f"DMARC: {dmarc_records[0][:200]}",
                "No action needed. Move the policy to `p=reject` once "
                "you have monitored reports.",
                "ok-dmarc",
            )
        )
    elif is_hosting_subdomain(host):
        findings.append(
            finding(
                "Info",
                "DMARC record not applicable here",
                f"{host} is a subdomain of an app-hosting platform, so "
                "it does not send mail from this address — email "
                "authentication lives on the project's own domain.",
                "No action needed. If the project gets its own domain, "
                "publish a DMARC record for it.",
                "dmarc-not-applicable",
            )
        )
    else:
        findings.append(
            finding(
                "Medium",
                "Missing DMARC record",
                f"No TXT record containing v=DMARC1 found for "
                f"_dmarc.{host}.",
                "Publish a DMARC TXT record at _dmarc, starting with "
                "`v=DMARC1; p=none; rua=mailto:dmarc@{host}` and moving "
                "to `p=quarantine` then `p=reject`.",
                "missing-dmarc",
            )
        )
    return findings
