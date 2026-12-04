"""Seed the demo account: ``python manage.py seed_demo_user``.

Creates (or updates) the ``demo`` user and, if it has no scans yet,
runs three real example scans for it so the demo dashboard is not empty.

Password: read from the DEMO_PASSWORD environment variable. It is never
hard-coded here and never written to the repo. If DEMO_PASSWORD is not
set, a random password is generated and printed once to the console —
the one-click Demo login button does not need it (it logs the demo user
in directly), but direct login as ``demo`` does.

Run this once after deploy (Render shell or a release command), and
again after any database reset. It is idempotent: re-running it will
not duplicate the user or the example scans.
"""

import os

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand
from django.utils.crypto import get_random_string

from scanner.agents.orchestrator import run_scan
from scanner.models import Finding, Scan

DEMO_USERNAME = "demo"
DEMO_EMAIL = "demo@makeitsecure.demo"
EXAMPLE_URLS = [
    "https://example.com",
    "https://mist-gardens-8ubs3j5kj-gaurav-kumars-projects-d1b6218d.vercel.app",
    "https://makeitsecure.onrender.com",
]


class Command(BaseCommand):
    help = "Create/update the demo user and seed its example scans."

    def handle(self, *args, **options):
        User = get_user_model()
        password = os.environ.get("DEMO_PASSWORD") or ""
        generated = False
        if not password:
            password = get_random_string(16)
            generated = True

        user, created = User.objects.get_or_create(
            username=DEMO_USERNAME,
            defaults={"email": DEMO_EMAIL, "first_name": "Demo"},
        )
        if created:
            user.set_password(password)
            user.save()
            self.stdout.write(self.style.SUCCESS("Created demo user."))
        elif os.environ.get("DEMO_PASSWORD"):
            # Only rotate when Cel explicitly set a password in env.
            user.set_password(password)
            user.save()
            self.stdout.write("Updated demo user password from DEMO_PASSWORD.")
        else:
            self.stdout.write("Demo user already exists; password unchanged.")

        if generated:
            self.stdout.write(
                self.style.WARNING(
                    "DEMO_PASSWORD was not set — a random password was "
                    f"generated for this run: {password}\n"
                    "Save it if you need direct login as demo, or set "
                    "DEMO_PASSWORD in env and re-run to set your own. "
                    "The one-click Demo login button does not need it."
                )
            )

        if user.scans.exists():
            self.stdout.write("Demo user already has example scans; skipping.")
            return

        for url in EXAMPLE_URLS:
            try:
                report = run_scan(url)
            except Exception as exc:  # noqa: BLE001 — seeding must not crash
                self.stdout.write(
                    self.style.WARNING(f"Skipped example scan {url}: {exc}")
                )
                continue
            scan = Scan.objects.create(
                user=user,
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
            self.stdout.write(
                f"Seeded example scan: {url} — "
                f"{report['score']}/100 ({report['grade']})"
            )
        self.stdout.write(self.style.SUCCESS("Demo seed complete."))
