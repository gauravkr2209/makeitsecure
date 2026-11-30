import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "makeitsecure.settings")

import django

django.setup()

from scanner.agents.orchestrator import run_scan  # noqa: E402

TARGETS = [
    "https://example.com",
    "https://mist-gardens-8ubs3j5kj-gaurav-kumars-projects-d1b6218d.vercel.app",
    "https://www.python.org",
]

for url in TARGETS:
    print("=" * 70)
    print("URL:", url)
    try:
        report = run_scan(url)
    except Exception as exc:
        print("SCAN FAILED:", type(exc).__name__, exc)
        continue
    print(f"SCORE: {report['score']}/100  GRADE: {report['grade']}  "
          f"AI explanations: {report['ai_explanations']}")
    by_sev = {}
    for f in report["findings"]:
        by_sev.setdefault(f["severity"], []).append(f)
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        items = by_sev.get(sev, [])
        print(f"  {sev}: {len(items)}")
        for f in items:
            print(f"    - [{f['code']}] {f['title']}")
            print(f"      evidence: {f['evidence'][:180]}")
    with open(f"/tmp/scan-{report['host'].replace('.', '_')}.json", "w") as fh:
        json.dump(report, fh, indent=2, default=str)
    print("  saved:", f"/tmp/scan-{report['host'].replace('.', '_')}.json")
