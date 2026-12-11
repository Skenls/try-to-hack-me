import json
import logging
from datetime import timedelta
from hashlib import sha256
from ipaddress import ip_address, ip_network
from time import time
from uuid import uuid4

from django.conf import settings
from django.contrib.auth import logout
from django.core.exceptions import RequestDataTooBig, TooManyFieldsSent
from django.db import connection
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.http.request import split_domain_port
from django.shortcuts import render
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

PASSWORD_ACTIONS = {
    "/account/password": ("password_change", 5),
    HEADLESS_PREFIX + "account/password/change": ("password_change", 5),
    "/account/reauthenticate": ("reauthenticate", 10),
    HEADLESS_PREFIX + "auth/reauthenticate": ("reauthenticate", 10),
}


def client_ip(request):
    raw_ip = (request.META.get("REMOTE_ADDR", "") if settings.LOCAL
              else request.headers.get("X-TTHM-Client-IP", ""))
    return str(ip_address(raw_ip))


def client_bucket(request):
    address = ip_address(client_ip(request))
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ip_network(f"{address}/64", strict=False))
    return str(address)


def security_event(request, event, **details):
    try:
        ip = client_ip(request) if request is not None else None
    except ValueError:
        ip = None
    log.info("%s", json.dumps({
        "event": event, "ip": ip, "request_id": getattr(request, "tthm_request_id", None), **details,
    }, ensure_ascii=True))


def session_reference(session_key):
    return sha256(f"tthm:session:v1:{session_key}".encode("ascii")).hexdigest()


def protected_action(request, action, account_id):
    session_key = request.session.session_key
    if session_key:
        security_event(request, action, account_id=account_id,
                       session_ref=session_reference(session_key))


def csrf_failure(request, reason=""):
    if request.path.startswith(("/api/", "/_allauth/")):
        return JsonResponse({"error": "csrf_failed"}, status=403)
    return render(request, "board/error.html", {"message": "Защитная проверка не пройдена. Обновите страницу."}, status=403)


def bad_request(request, exception):
    if isinstance(exception, RequestDataTooBig):
        return error(request, "too_large", "Запрос слишком большой.", 413)
    return error(request, "invalid_request", "Некорректный запрос.", 400)


def error(request, code, message, status):
    if request.path.startswith(("/api/", "/_allauth/")):
        return JsonResponse({"error": code}, status=status)
    return HttpResponse(message, status=status, content_type="text/plain; charset=utf-8")


class ResponsePolicy:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.tthm_request_id = uuid4().hex
        response = self.get_response(request)
        response["X-Request-ID"] = request.tthm_request_id
        if settings.LOCAL:
            response["Server"] = "TTHM"
        response["Cross-Origin-Resource-Policy"] = "same-origin"
        response["Cross-Origin-Opener-Policy"] = "same-origin"
        if not request.path.startswith("/static/"):
            add_never_cache_headers(response)
            response["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response


def limit(scope, key, cap, seconds):
    bucket = salted_hmac("rate:v2:" + scope, key.encode("utf-8", errors="surrogatepass"),
                        algorithm="sha256").hexdigest()
    interval = timedelta(seconds=seconds / cap)
    with connection.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO tthm_ratewindow (bucket, expires_at, hits)
            VALUES (%s, statement_timestamp() + %s, 1)
            ON CONFLICT (bucket) DO UPDATE SET
                expires_at = GREATEST(tthm_ratewindow.expires_at, statement_timestamp()) + %s,
                hits = 1
            WHERE tthm_ratewindow.expires_at <= statement_timestamp() + %s
            RETURNING hits
            """,
            [bucket, interval, interval, timedelta(seconds=seconds) - interval],
        )
        return cursor.fetchone() is not None


def limited_response(request, scope):
    security_event(request, "request_rate_limited", scope=scope)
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
        fetch_site = request.headers.get("Sec-Fetch-Site")
        if fetch_site and fetch_site not in {"same-origin", "none"}:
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

        return self.get_response(request)


class RequestThrottle:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view, args, kwargs):
        path = request.path
        reading = request.method in {"GET", "HEAD"}
        if reading and (settings.ADMIN_SITE or not (
            path == "/posts" or path.startswith(("/api/", HEADLESS_PREFIX))
        )):
            return None
        try:
            ip = client_bucket(request)
        except ValueError:
            return error(request, "invalid_peer", "Некорректный запрос.", 400)

        if reading:
            if not limit("read:ip", ip, 240, 60):
                return limited_response(request, "read")
            return None

        if request.method == "POST" and (path in PASSWORD_ACTIONS or path == "/posts"):
            user = getattr(request, "user", None)
            if user is not None and user.is_authenticated:
                scope, cap = PASSWORD_ACTIONS.get(path, ("publish", 60))
                if not limit(scope + ":user", str(user.pk), cap, 60):
                    return limited_response(request, scope)
        if path in SIGNUP_PATHS:
            scope, ip_cap, account_cap, field = "signup", 10, 4, "username"
        elif path in LOGIN_FIELDS or path == "/admin/login":
            scope, ip_cap, account_cap, field = "login", 30, 10, LOGIN_FIELDS.get(path)
        else:
            scope, ip_cap, account_cap, field = "write", 60, 0, None
        if not limit(scope + ":ip", ip, ip_cap, 60):
            return limited_response(request, scope)
        if field is None:
            return None

        try:
            fields = (json.loads(request.body or b"{}")
                      if path.startswith(HEADLESS_PREFIX) else request.POST)
        except RequestDataTooBig as exc:
            return bad_request(request, exc)
        except (ValueError, RecursionError, TooManyFieldsSent):
            return error(request, "invalid_request", "Некорректный запрос.", 400)
        if not hasattr(fields, "get"):
            return error(request, "invalid_request", "Некорректный запрос.", 400)

        identity = fields.get(field)
        if isinstance(identity, str) and identity.strip():
            key = identity.strip().lower()[:254]
            key = f"{ip}|{key}"
            if not limit(scope + ":identity", key, account_cap, 60):
                return limited_response(request, scope)
        return None


def moderation_for(account_id):
    return Moderation.objects.filter(account_id=account_id).values_list("blocked", "generation").first() or (False, 0)


def record_login(sender, request, user, **kwargs):
    request.session["moderation_generation"] = moderation_for(user.pk)[1]
    request.session["started"] = request.session["seen"] = int(time())
    protected_action(request, "login_succeeded", user.pk)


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
