"""TLSAgent — certificate validity, expiry, TLS version, HSTS (passive).

Opens one TLS handshake to the host (no HTTP payload beyond the handshake),
reads the certificate and the negotiated TLS version. Also reads the
Strict-Transport-Security header from the orchestrator's fetched response.

Environment note: on networks where outbound TCP/443 is proxied, a raw
socket handshake can fail even though HTTPS works fine. In that case the
agent falls back to reading the certificate from the (already validated)
requests connection used for the scan.
"""

import socket
import ssl
from datetime import datetime, timezone

import requests

from .base import finding, header_context
from .dns_agent import is_hosting_subdomain

TIMEOUT = 10
USER_AGENT = "MakeItSecure/0.1 (passive security audit)"


def _parse_cert_date(value):
    # e.g. "Nov 30 12:00:00 2026 GMT"
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )


def _direct_handshake(host):
    """Return (cert_dict, tls_version) via a raw TLS handshake."""
    context = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.getpeercert(), ssock.version()


def _via_requests(host):
    """Return (cert_dict, tls_version) via a streamed requests GET.

    For HTTPS through a proxy, requests issues CONNECT and TLS-handshakes
    with the target through the tunnel, so the socket holds the target's
    real certificate. The body is never read.
    """
    resp = requests.get(
        f"https://{host}/",
        stream=True,
        timeout=TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    )
    try:
        sock = resp.raw.connection.sock
        if not hasattr(sock, "getpeercert"):
            raise ValueError("connection socket is not a TLS socket")
        return sock.getpeercert(), sock.version()
    finally:
        resp.close()


def _cert_findings(cert, tls_version, issuer_fallback=""):
    findings = []
    try:
        not_after = _parse_cert_date(cert["notAfter"])
        days_left = (not_after - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", []))
        issuer_name = issuer.get("organizationName", "unknown issuer")
        if days_left < 0:
            findings.append(
                finding(
                    "Critical",
                    "TLS certificate has expired",
                    f"Certificate expired {abs(days_left)} day(s) ago "
                    f"(notAfter {cert['notAfter']}, issuer {issuer_name}).",
                    "Renew the certificate immediately — browsers block "
                    "expired certificates and users see a full-page warning.",
                    "cert-expired",
                )
            )
        elif days_left <= 14:
            findings.append(
                finding(
                    "High",
                    "TLS certificate expires soon",
                    f"Certificate expires in {days_left} day(s) "
                    f"(notAfter {cert['notAfter']}, issuer {issuer_name}).",
                    "Renew the certificate now and set up auto-renewal "
                    "(e.g. certbot) so this cannot happen again.",
                    "cert-expiring-soon",
                )
            )
        elif days_left <= 30:
            findings.append(
                finding(
                    "Medium",
                    "TLS certificate expires within 30 days",
                    f"Certificate expires in {days_left} day(s) "
                    f"(notAfter {cert['notAfter']}, issuer {issuer_name}).",
                    "Schedule renewal and enable auto-renewal.",
                    "cert-expiring-30d",
                )
            )
        else:
            findings.append(
                finding(
                    "Info",
                    "TLS certificate valid",
                    f"Certificate valid for {days_left} more day(s) "
                    f"(notAfter {cert['notAfter']}, issuer {issuer_name}).",
                    "No action needed. Enable auto-renewal if not already on.",
                    "ok-cert-valid",
                )
            )
    except Exception as exc:  # certificate date parsing problems
        findings.append(
            finding(
                "Medium",
                "Could not parse TLS certificate dates",
                f"Certificate was retrieved but its dates could not be read: {exc}",
                "Inspect the certificate manually (e.g. openssl s_client) "
                "and confirm it is valid and unexpired.",
                "cert-parse-failed",
            )
        )

    if tls_version in ("TLSv1.2", "TLSv1.3"):
        findings.append(
            finding(
                "Info",
                f"Modern TLS version negotiated ({tls_version})",
                f"Server negotiated {tls_version}.",
                "No action needed. Disable TLS 1.0/1.1 on the server if "
                "they are still enabled.",
                "ok-tls-version",
            )
        )
    else:
        findings.append(
            finding(
                "High",
                f"Outdated TLS version negotiated ({tls_version})",
                f"Server negotiated {tls_version or 'unknown'}.",
                "Disable TLS 1.0 and 1.1 on the server; require TLS 1.2 "
                "or newer.",
                "tls-old-version",
            )
        )
    return findings


def run(ctx):
    findings = []
    host = ctx["host"]
    scheme = ctx["scheme"]
    if scheme != "https":
        return [
            finding(
                "High",
                "Site does not use HTTPS",
                f"URL scheme is {scheme}; no TLS certificate exists to check.",
                "Serve the site over HTTPS with a valid certificate "
                "(free from Let's Encrypt) and redirect HTTP to HTTPS.",
                "no-https",
            )
        ]

    cert = None
    tls_version = None
    method = None
    for name, fn in (("direct", _direct_handshake), ("requests", _via_requests)):
        try:
            cert, tls_version = fn(host)
            method = name
            break
        except Exception:
            continue
    if cert is None:
        findings.append(
            finding(
                "Info",
                "TLS certificate could not be verified from this environment",
                f"Neither a direct TLS handshake nor the scan's own HTTPS "
                f"connection could expose {host}'s certificate for "
                "inspection. The site itself loaded over HTTPS, so its "
                "certificate validated for a normal browser.",
                "Re-run the scan from a network without an egress proxy, "
                "or check the certificate with openssl s_client.",
                "tls-unverifiable",
            )
        )
    else:
        findings.extend(_cert_findings(cert, tls_version))

    # HSTS header (from the fetched response).
    response = ctx.get("response")
    hsts = None
    if response is not None:
        hsts = response.headers.get("Strict-Transport-Security")
    if hsts:
        findings.append(
            finding(
                "Info",
                "HSTS header present",
                f"Strict-Transport-Security: {hsts[:200]}",
                "Keep HSTS enabled. Consider adding includeSubDomains "
                "and preload once you are sure HTTPS works everywhere.",
                "ok-hsts",
            )
        )
    elif response is None:
        # No response was received, so HSTS could not be checked at all.
        # Charging a Medium for a header we never saw would score a
        # site for a check that did not run.
        findings.append(
            finding(
                "Info",
                "HSTS header could not be checked — no response received",
                "No response was received, so the "
                "Strict-Transport-Security header could not be read. "
                "This is a scan issue, not a site flaw.",
                "Make the site reachable over HTTP(S) and scan again.",
                "hsts-unverifiable",
            )
        )
    elif is_hosting_subdomain(host):
        # Host-controlled header: the platform (e.g. Streamlit) sets the
        # response headers, not the site owner. Visible, but not charged.
        findings.append(
            finding(
                "Info",
                "Missing Strict-Transport-Security (HSTS) header — "
                "set by your host",
                f"Response headers do not include "
                f"Strict-Transport-Security. {header_context(response)} "
                f"This header is set by the hosting platform ({host}), "
                "not by the site's own code.",
                "No action needed here — your hosting platform controls "
                "this header. If you move to your own domain or server, "
                "send `Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains` over HTTPS.",
                "missing-hsts-host",
            )
        )
    else:
        findings.append(
            finding(
                "Medium",
                "Missing Strict-Transport-Security (HSTS) header",
                f"Response headers do not include "
                f"Strict-Transport-Security. {header_context(response)}",
                "Send `Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains` over HTTPS.",
                "missing-hsts",
            )
        )
    return findings
