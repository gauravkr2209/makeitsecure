from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("scan/", views.start_scan, name="start_scan"),
    path("results/<int:scan_id>/", views.results, name="results"),
    path("results/<int:scan_id>/advisor/", views.advisor, name="advisor"),
    path("report/<int:scan_id>/", views.report, name="report"),
    # Technical SEO (v8): served by Django, not static files, so the
    # disallows always match the live URLconf.
    path("robots.txt", views.robots_txt, name="robots_txt"),
    path("sitemap.xml", views.sitemap_xml, name="sitemap_xml"),
    # Auth (v4): Django built-in auth + one-click demo login.
    path("signup/", views.signup, name="signup"),
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("demo-login/", views.demo_login, name="demo_login"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path(
        "dashboard/scans/<int:scan_id>/delete/",
        views.delete_scan,
        name="delete_scan",
    ),
]
