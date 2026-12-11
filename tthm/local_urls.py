from django.conf import settings
from django.contrib.staticfiles.views import serve
from django.urls import include, path, re_path
from django.views.decorators.http import require_safe

# Loopback-only Compose uses Django middleware for its static responses.
urlpatterns = [
    re_path(r"^static/(?P<path>.+)$", require_safe(serve), {"insecure": True}),
    path("", include("tthm.admin_urls" if settings.ADMIN_SITE else "tthm.urls")),
]

handler400 = "tthm.middleware.bad_request"
