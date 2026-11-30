from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("scan/", views.start_scan, name="start_scan"),
    path("results/<int:scan_id>/", views.results, name="results"),
    path("report/<int:scan_id>/", views.report, name="report"),
]
