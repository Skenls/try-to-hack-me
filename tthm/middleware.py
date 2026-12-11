import hashlib
import json
import logging
from datetime import datetime, timezone
from ipaddress import ip_address
from time import time

from django.conf import settings
from django.contrib.auth import logout
from django.core.exceptions import RequestDataTooBig
from django.db import connection, transaction
from django.http import HttpResponse, JsonResponse
from django.utils.cache import add_never_cache_headers
from django.utils.crypto import salted_hmac

from .models import Moderation

log = logging.getLogger("tthm.security")

HEADLESS_PREFIX = "/_allauth/browser/v1/"
HEADLESS_ROUTES = {
    "auth/session": {"GET", "DELETE"},
    "auth/login": {"POST"},
    "auth/reauthenticate": {"POST"},
    "auth/signup": {"POST"},
    "auth/email/verify": {"POST", "GET"},
    "auth/email/verify/resend": {"POST"},
    "auth/password/request": {"POST"},
    "auth/password/reset": {"POST", "GET"},
    "account/password/change": {"POST"},
}
AUTH_FREEZE_PATHS = (
    "/register", "/login/recover",
    f"{HEADLESS_PREFIX}auth/signup",
    f"{HEADLESS_PREFIX}auth/password",
    f"{HEADLESS_PREFIX}auth/email/verify",
)
SIGNUP_PATHS = {"/register", HEADLESS_PREFIX + "auth/signup"}
CODE_PATHS = ("/login/recover", "/register/verify", f"{HEADLESS_PREFIX}auth/password", f"{HEADLESS_PREFIX}auth/email")


def error(request, code, message, status):
    if request.path.startswith(("/api/", "/_allauth/")):
        return JsonResponse({"error": code}, status=status)
    return HttpResponse(message, status=status, content_type="text/plain; charset=utf-8")


class ResponsePolicy:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response["Cross-Origin-Resource-Policy"] = "same-origin"
        response["Cross-Origin-Opener-Policy"] = "same-origin"
        if not request.path.startswith("/static/"):
            add_never_cache_headers(response)
            response["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response


def limit(scope, key, cap, seconds):
    now = int(time())
    end = now - now % seconds + seconds
    bucket = salted_hmac("rate:" + scope, f"{end}:{key}", algorithm="sha256").hexdigest()
    expires = datetime.fromtimestamp(end, tz=timezone.utc)
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO tthm_ratewindow (bucket, expires_at, hits) VALUES (%s, %s, 1)
            ON CONFLICT (bucket) DO UPDATE SET hits = tthm_ratewindow.hits + 1
            WHERE tthm_ratewindow.hits < %s
            RETURNING hits
            """,
            [bucket, expires, cap],
        )
        return cursor.fetchone() is not None


def limited_response(request):
    log.warning("request_rate_limited")
    response = error(request, "rate_limited", "Слишком много запросов. Повторите позже.", 429)
    response["Retry-After"] = "60"
    return response


class RequestLimits:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.headers.get("Sec-Fetch-Site") == "cross-site":
            if request.method not in {"GET", "HEAD"} or request.path.startswith(("/api/", "/_allauth/")):
                return error(request, "cross_site_request", "Запрос отклонён.", 403)
        if settings.AUTH_FROZEN and request.path.startswith(AUTH_FREEZE_PATHS):
            return error(request, "temporarily_unavailable", "Операция временно недоступна.", 503)
        length = request.META.get("CONTENT_LENGTH", "")
        if length and (not length.isascii() or not length.isdecimal() or len(length) > 8):
            return error(request, "invalid_length", "Некорректный запрос.", 400)
        if length and int(length) > settings.DATA_UPLOAD_MAX_MEMORY_SIZE:
            return error(request, "too_large", "Запрос слишком большой.", 413)
        if request.method not in {"GET", "HEAD", "POST", "DELETE", "PATCH"}:
            return error(request, "method_not_allowed", "Метод не поддерживается.", 405)
        if request.path.startswith("/_allauth/"):
            name = request.path.removeprefix(HEADLESS_PREFIX)
            methods = HEADLESS_ROUTES.get(name)
            if not request.path.startswith(HEADLESS_PREFIX) or methods is None:
                return error(request, "not_found", "Страница не найдена.", 404)
            if request.method not in methods:
                return error(request, "method_not_allowed", "Метод не поддерживается.", 405)
            if request.method in {"POST", "PATCH"} and request.content_type != "application/json":
                return error(request, "unsupported_media_type", "Ожидается JSON.", 415)

        # Serialize browser requests that may consume an email or recovery code.
        # The outer transaction includes the session write during response handling.
        keys = self.lock_keys(request)
        if keys:
            with transaction.atomic():
                with connection.cursor() as cursor:
                    for key in sorted(keys):
                        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])
                return self.get_response(request)
        return self.get_response(request)

    def lock_keys(self, request):
        if request.method != "POST":
            return set()
        if request.path.startswith(CODE_PATHS):
            session = request.COOKIES.get(settings.SESSION_COOKIE_NAME)
            return {self.lock_key("verification", session)} if session else set()

        # Make the uniqueness check and creation see one registration at a time
        # for each email and username. Database constraints remain the final guard.
        if request.path not in SIGNUP_PATHS:
            return set()
        try:
            fields = (json.loads(request.body or b"{}")
                      if request.content_type == "application/json" else request.POST)
        except (ValueError, RecursionError, RequestDataTooBig):
            return set()
        if not hasattr(fields, "get"):
            return set()
        return {
            self.lock_key(name, value.strip().lower())
            for name in ("email", "username")
            if isinstance(value := fields.get(name), str) and 0 < len(value) <= 254
        }

    @staticmethod
    def lock_key(scope, value):
        digest = hashlib.sha256(f"{scope}:{value}".encode()).digest()
        return int.from_bytes(digest[:8], "big", signed=True)


class RequestThrottle:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view, args, kwargs):
        if request.method in {"GET", "HEAD"}:
            return None
        raw_ip = request.META.get("REMOTE_ADDR", "")
        if not settings.LOCAL:
            raw_ip = request.META.get("HTTP_X_TTHM_CLIENT_IP", "")
        try:
            ip = str(ip_address(raw_ip))
        except ValueError:
            return error(request, "invalid_peer", "Некорректный запрос.", 400)

        path = request.path
        if path in SIGNUP_PATHS:
            scope, ip_cap, account_cap = "signup", 10, 4
        elif path in {"/login", HEADLESS_PREFIX + "auth/login", "/admin/login"}:
            scope, ip_cap, account_cap = "login", 30, 10
        elif path in {"/login/recover", HEADLESS_PREFIX + "auth/password/request",
                      HEADLESS_PREFIX + "auth/email/verify/resend"}:
            scope, ip_cap, account_cap = "mail", 12, 4
        else:
            scope, ip_cap, account_cap = "write", 60, 0
        if not limit(scope + ":ip", ip, ip_cap, 60):
            return limited_response(request)
        if not account_cap:
            return None

        try:
            fields = (json.loads(request.body or b"{}")
                      if request.content_type == "application/json" else request.POST)
        except (ValueError, RecursionError, RequestDataTooBig):
            return error(request, "invalid_request", "Некорректный запрос.", 400)
        if not hasattr(fields, "get"):
            return error(request, "invalid_request", "Некорректный запрос.", 400)

        if scope in {"signup", "mail"} and not limit("mail:global", "-", 60, 60):
            return limited_response(request)
        key = fields.get("email") if scope in {"signup", "mail"} else fields.get("username") or fields.get("login")
        if isinstance(key, str) and not limit(scope + ":identity", key.strip().lower()[:254], account_cap, 60):
            return limited_response(request)
        return None


def moderation_for(account_id):
    return Moderation.objects.filter(account_id=account_id).values_list("blocked", "generation").first() or (False, 0)


def record_login(sender, request, user, **kwargs):
    request.session["moderation_generation"] = moderation_for(user.pk)[1]
    request.session["started"] = request.session["seen"] = int(time())
    log.info("login_succeeded")


class AccountAccess:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not settings.ADMIN_SITE and request.user.is_authenticated:
            now = int(time())
            blocked, generation = moderation_for(request.user.pk)
            session = request.session
            if (blocked or generation != session.get("moderation_generation")
                    or now - session.get("started", 0) >= 8 * 3600
                    or now - session.get("seen", 0) >= 30 * 60):
                logout(request)
            elif now - session["seen"] >= 60:
                session["seen"] = now
        return self.get_response(request)
