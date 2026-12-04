"""SecurityHeadersMiddleware — sends real security headers on every
MakeItSecure response (including static files).

This is what makes makeitsecure.onrender.com score 90+ on its own
scanner: CSP, Permissions-Policy, X-Frame-Options, X-Content-Type-Options
and Referrer-Policy. HSTS is left to Django's SecurityMiddleware
(SECURE_HSTS_* in settings), which only sends it over HTTPS — browsers
ignore HSTS over plain HTTP anyway.

CSP notes: the site uses Google Fonts (CSS + font files), one inline
<script> on the home page, the <style> block in base.html and inline
style attributes, and a data: SVG favicon — so script/style allow
'unsafe-inline' and font/style allow the Google Fonts origins. There
is no other external JS, so script-src stays 'self' + inline only.
"""

CSP_VALUE = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "object-src 'none'"
)

PERMISSIONS_POLICY_VALUE = (
    "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
)


class SecurityHeadersMiddleware:
    """Add security headers to every response."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response["Content-Security-Policy"] = CSP_VALUE
        response["Permissions-Policy"] = PERMISSIONS_POLICY_VALUE
        response["X-Frame-Options"] = "DENY"
        response["X-Content-Type-Options"] = "nosniff"
        response["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response
