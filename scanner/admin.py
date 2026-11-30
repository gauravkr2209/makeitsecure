from django.contrib import admin

from .models import Finding, Scan


class FindingInline(admin.TabularInline):
    model = Finding
    extra = 0
    readonly_fields = ("severity", "title", "evidence", "fix")


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = ("url", "score", "grade", "ai_explanations", "created_at")
    list_filter = ("grade",)
    search_fields = ("url",)
    inlines = [FindingInline]


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("title", "severity", "scan")
    list_filter = ("severity",)
