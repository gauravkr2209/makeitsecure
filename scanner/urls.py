from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("scan/", views.start_scan, name="start_scan"),
    path("results/<int:scan_id>/", views.results, name="results"),
    path("report/<int:scan_id>/", views.report, name="report"),
    # Auth (v4): Django built-in auth + one-click demo login.
    path("signup/", views.signup, name="signup"),
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("demo-login/", views.demo_login, name="demo_login"),
    path("dashboard/", views.dashboard, name="dashboard"),
]
