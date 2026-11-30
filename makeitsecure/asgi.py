"""ASGI config for MakeItSecure."""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "makeitsecure.settings")

application = get_asgi_application()
