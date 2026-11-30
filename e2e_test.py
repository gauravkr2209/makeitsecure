"""End-to-end test of the Django views: POST a scan, follow to results,
download the Markdown report. Run: .venv/bin/python e2e_test.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "makeitsecure.settings")

import django

django.setup()

from django.conf import settings  # noqa: E402

settings.ALLOWED_HOSTS += ["testserver"]

from django.test import Client  # noqa: E402

from scanner.models import Finding, Scan  # noqa: E402

client = Client()

# 1. Home page
resp = client.get("/")
print("GET / ->", resp.status_code)
assert resp.status_code == 200
assert b"Scan website" in resp.content

# 2. POST a scan (test client bypasses CSRF enforcement by default)
resp = client.post("/scan/", {"url": "https://example.com"})
print("POST /scan/ ->", resp.status_code, "redirect:", resp.get("Location", ""))
assert resp.status_code == 302
scan_id = int(resp["Location"].rstrip("/").split("/")[-1])

# 3. Results page
resp = client.get(f"/results/{scan_id}/")
print(f"GET /results/{scan_id}/ ->", resp.status_code)
assert resp.status_code == 200
assert b"/100" in resp.content
assert b"Missing Content-Security-Policy" in resp.content

# 4. Markdown report download
resp = client.get(f"/report/{scan_id}/")
print(f"GET /report/{scan_id}/ ->", resp.status_code,
      resp.get("Content-Type"), resp.get("Content-Disposition"))
assert resp.status_code == 200
assert b"# MakeItSecure" in resp.content
assert b"Missing Content-Security-Policy" in resp.content

# 5. DB state
scan = Scan.objects.get(id=scan_id)
print(f"DB: Scan {scan.id} {scan.url} score={scan.score} grade={scan.grade} "
      f"findings={scan.findings.count()} "
      f"severities={sorted(set(scan.findings.values_list('severity', flat=True)))}")
print("E2E OK")
