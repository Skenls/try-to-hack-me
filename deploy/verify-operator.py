import os
from importlib.util import find_spec
from unittest.mock import patch

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tthm.settings")

import django

django.setup()

from django.conf import settings
from django.test import Client

assert settings.ADMIN_SITE and not settings.LOCAL
assert "allauth" not in settings.INSTALLED_APPS
assert all("allauth" not in name for name in settings.MIDDLEWARE)
assert find_spec("tthm.views") is None
browser = Client(HTTP_HOST=settings.HOST, enforce_csrf_checks=True)
assert browser.get("/admin/", secure=True).status_code == 403
assert browser.get("/admin/login", secure=True).status_code == 404
gateway = {
    "HTTP_X_TTHM_GATEWAY": settings.GATEWAY_SECRET,
    "HTTP_X_TTHM_OPERATOR": settings.OPERATOR_SUBJECTS[0],
    "HTTP_X_TTHM_CLIENT_IP": "192.0.2.1",
    "HTTP_ORIGIN": f"https://{settings.HOST}",
}
denied = browser.post("/admin/accounts/1/block", secure=True, **gateway)
assert denied.status_code == 403
assert "Защитная проверка не пройдена" in denied.content.decode()

# Exercise the deployed view and template with a synthetic account, offline.
with patch("django.db.connection.cursor") as cursor:
    cursor.return_value.fetchmany.side_effect = [[(1, "fixture", "")], [], [], []]
    dashboard = browser.get("/admin/", secure=True, **gateway)
assert dashboard.status_code == 200
assert "Модерация" in dashboard.content.decode()
assert b"/admin/accounts/1/block" in dashboard.content
assert settings.CSRF_COOKIE_NAME in dashboard.cookies
print("Production operator boot passed.")
