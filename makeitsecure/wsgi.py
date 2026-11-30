"""WSGI config for MakeItSecure."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "makeitsecure.settings")

application = get_wsgi_application()
