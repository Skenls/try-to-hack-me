import os
from importlib.util import find_spec

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tthm.settings")

import django

django.setup()

from django.conf import settings
from django.test import Client

assert settings.ADMIN_SITE and not settings.LOCAL
assert "allauth" not in settings.INSTALLED_APPS
assert all("allauth" not in name for name in settings.MIDDLEWARE)
assert find_spec("tthm.views") is None
browser = Client(HTTP_HOST=settings.HOST)
assert browser.get("/admin/", secure=True).status_code == 403
assert browser.get("/admin/login", secure=True).status_code == 404
print("Production operator boot passed.")
