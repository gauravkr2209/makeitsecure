"""Django settings for MakeItSecure — passive multi-agent website security auditor."""

import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.environ.get(
    "DJANGO_SECRET_KEY", "django-insecure-dev-only-change-me"
)

# Local dev defaults to True; set DEBUG=False in production (.env).
DEBUG = os.environ.get("DEBUG", "True") == "True"

# Safety net: the fallback key above is public (it ships in the repo),
# so running with DEBUG off and no real key would sign every session
# and CSRF token with a key anyone can read. Fail loudly instead of
# silently running insecurely. Local dev (DEBUG=True) is unaffected,
# and Render always sets DJANGO_SECRET_KEY (render.yaml generates it).
if not DEBUG and SECRET_KEY == "django-insecure-dev-only-change-me":
    raise ImproperlyConfigured(
        "DJANGO_SECRET_KEY is not set. Set a random secret key in the "
        "environment (Render: Environment tab) before running with "
        "DEBUG=False."
    )

ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get("ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")
    if h.strip()
]

# Render sets RENDER_EXTERNAL_HOSTNAME to the service's public hostname.
# Trust it for Host and CSRF checks so the deployed app accepts its own URL.
_render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
if _render_host:
    if _render_host not in ALLOWED_HOSTS:
        ALLOWED_HOSTS.append(_render_host)
    CSRF_TRUSTED_ORIGINS = [f"https://{_render_host}"]

# Optional Gemini key. Empty string = template explanations (no AI calls).
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")

# Optional Nebius Token Factory key + model. Empty key = skipped in the
# explanation chain. The model defaults to a small fast DeepSeek model.
NEBIUS_API_KEY = os.environ.get("NEBIUS_API_KEY", "")
NEBIUS_MODEL = os.environ.get(
    "NEBIUS_MODEL", "deepseek-ai/DeepSeek-V4.1-Flash-1017-fast"
)

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "scanner",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "scanner.middleware.SecurityHeadersMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "makeitsecure.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "makeitsecure.wsgi.application"

# Auth (v4): our login page lives at /login/, not Django's default
# /accounts/login/. Without this, @login_required would send anonymous
# dashboard visitors to a URL that does not exist.
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "home"

# --- Own-site hardening (v4): make makeitsecure.onrender.com score 90+ ---
# Render runs behind a proxy that terminates TLS; the forwarded-proto
# header is how Django knows the request was HTTPS. Without it,
# SECURE_SSL_REDIRECT would loop and request.is_secure() would be False.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# True only on Render (RENDER_EXTERNAL_HOSTNAME is set there by Render).
# Locally this stays False so http://127.0.0.1:8000 keeps working and
# login cookies are still sent over plain HTTP in dev.
_ON_RENDER = bool(os.environ.get("RENDER_EXTERNAL_HOSTNAME"))
SECURE_SSL_REDIRECT = _ON_RENDER
SESSION_COOKIE_SECURE = _ON_RENDER
CSRF_COOKIE_SECURE = _ON_RENDER
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"

# HSTS + related headers. Django only sends HSTS over HTTPS, so setting
# the seconds value unconditionally is safe for local HTTP dev.
SECURE_HSTS_SECONDS = 31536000  # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
X_FRAME_OPTIONS = "DENY"

# --- Database (v4): PostgreSQL in production, SQLite locally. ---
# Render's free SQLite file is ephemeral — it is wiped on every deploy,
# so users and scan history would vanish. Postgres persists. If
# DATABASE_URL is set (Render / Neon / Supabase), use it via
# dj-database-url; otherwise fall back to the local SQLite file.
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "db.sqlite3"}}
if os.environ.get("DATABASE_URL"):
    try:
        import dj_database_url

        DATABASES["default"] = dj_database_url.config(
            conn_max_age=600,
            conn_health_checks=True,
        )
    except ImportError:
        pass  # dj-database-url not installed; keep the SQLite fallback.

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "Asia/Kolkata"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
