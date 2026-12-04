from django.conf import settings
from django.db import models


class Scan(models.Model):
    """One passive security audit of a URL."""

    # v4: who ran it. Nullable so anonymous scans keep working with no
    # login required. SET_NULL so deleting a user keeps their scans.
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="scans",
    )
    url = models.URLField(max_length=500)
    final_url = models.URLField(max_length=500, blank=True, default="")
    score = models.IntegerField()
    grade = models.CharField(max_length=1)
    ai_explanations = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.url} — {self.score}/100 ({self.grade})"


class Finding(models.Model):
    """One structured finding from a checker agent."""

    SEVERITIES = [
        ("Critical", "Critical"),
        ("High", "High"),
        ("Medium", "Medium"),
        ("Low", "Low"),
        ("Info", "Info"),
    ]

    scan = models.ForeignKey(
        Scan, on_delete=models.CASCADE, related_name="findings"
    )
    severity = models.CharField(max_length=10, choices=SEVERITIES)
    title = models.CharField(max_length=255)
    evidence = models.TextField()
    fix = models.TextField()
    code = models.CharField(max_length=64, blank=True, default="")
    agent = models.CharField(max_length=32, blank=True, default="")
    explanation = models.TextField(blank=True, default="")
    explanation_source = models.CharField(
        max_length=16, default="template"
    )  # "template", "gemini" or "nebius"

    class Meta:
        ordering = ["id"]

    def __str__(self):
        return f"[{self.severity}] {self.title}"
