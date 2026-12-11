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
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.http.request import split_domain_port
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
    "account/password/change": {"POST"},
}
SIGNUP_PATHS = {"/register", HEADLESS_PREFIX + "auth/signup"}
LOGIN_FIELDS = {"/login": "login", HEADLESS_PREFIX + "auth/login": "username"}


def client_ip(request):
    raw_ip = (request.META.get("REMOTE_ADDR", "") if settings.LOCAL
              else request.headers.get("X-TTHM-Client-IP", ""))
    return str(ip_address(raw_ip))


def error(request, code, message, status):
    if request.path.startswith(("/api/", "/_allauth/")):
        return JsonResponse({"error": code}, status=status)
    return HttpResponse(message, status=status, content_type="text/plain; charset=utf-8")


class ResponsePolicy:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if settings.LOCAL:
            response["Server"] = "TTHM"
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
        if settings.LOCAL_HOST_ALIASES:
            host, port = split_domain_port(request.get_host())
            if host in settings.LOCAL_HOST_ALIASES and host != settings.HOST:
                if request.method not in {"GET", "HEAD"}:
                    return error(request, "wrong_local_host", "Откройте форму по основному локальному адресу.", 400)
                authority = f"{settings.HOST}:{port}" if port else settings.HOST
                return HttpResponseRedirect(f"{request.scheme}://{authority}{request.get_full_path()}")
        if request.headers.get("Sec-Fetch-Site") == "cross-site":
            if request.method not in {"GET", "HEAD"} or request.path.startswith(("/api/", "/_allauth/")):
                return error(request, "cross_site_request", "Запрос отклонён.", 403)
        if settings.AUTH_FROZEN and request.path in SIGNUP_PATHS:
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

        key = self.signup_lock_key(request)
        if key is not None:
            # Keep username validation and creation serialized for the same name.
            with transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])
                return self.get_response(request)
        return self.get_response(request)

    @staticmethod
    def signup_lock_key(request):
        if request.method != "POST" or request.path not in SIGNUP_PATHS:
            return None
        try:
            fields = (json.loads(request.body or b"{}")
                      if request.path.startswith(HEADLESS_PREFIX) else request.POST)
        except (ValueError, RecursionError, RequestDataTooBig):
            return None
        name = fields.get("username") if hasattr(fields, "get") else None
        if not isinstance(name, str) or not 0 < len(name) <= 150:
            return None
        digest = hashlib.sha256(f"username:{name.strip().lower()}".encode()).digest()
        return int.from_bytes(digest[:8], "big", signed=True)


class RequestThrottle:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view, args, kwargs):
        if request.method in {"GET", "HEAD"}:
            return None
        try:
            ip = client_ip(request)
        except ValueError:
            return error(request, "invalid_peer", "Некорректный запрос.", 400)

        path = request.path
        if path in SIGNUP_PATHS:
            scope, ip_cap, account_cap, field = "signup", 10, 4, "username"
        elif path in LOGIN_FIELDS or path == "/admin/login":
            scope, ip_cap, account_cap, field = "login", 30, 10, LOGIN_FIELDS.get(path)
        else:
            scope, ip_cap, account_cap, field = "write", 60, 0, None
        if not limit(scope + ":ip", ip, ip_cap, 60):
            return limited_response(request)
        if field is None:
            return None

        try:
            fields = (json.loads(request.body or b"{}")
                      if path.startswith(HEADLESS_PREFIX) else request.POST)
        except (ValueError, RecursionError, RequestDataTooBig):
            return error(request, "invalid_request", "Некорректный запрос.", 400)
        if not hasattr(fields, "get"):
            return error(request, "invalid_request", "Некорректный запрос.", 400)

        identity = fields.get(field)
        if isinstance(identity, str) and identity.strip():
            key = identity.strip().lower()[:254]
            if scope == "login":
                key = f"{ip}|{key}"
            if not limit(scope + ":identity", key, account_cap, 60):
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
