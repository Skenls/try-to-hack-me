import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from django.utils.csp import CSP

BASE_DIR = Path(__file__).resolve().parent.parent
LOCAL = os.environ.get("TTHM_LOCAL") == "1"
ADMIN_SITE = os.environ.get("TTHM_SITE") == "admin"
DEBUG = False


def required(name):
    value = os.environ.get(name)
    if not value:
        raise ImproperlyConfigured(f"Set {name}.")
    return value


SECRET_KEY = required("TTHM_SECRET_KEY")
if not LOCAL and len(SECRET_KEY) < 50:
    raise ImproperlyConfigured("Set a high-entropy TTHM_SECRET_KEY (50+ characters).")

HOST = os.environ.get("TTHM_HOST", "127.0.0.1" if LOCAL else "")
if not HOST or HOST.startswith(".") or "*" in HOST:
    raise ImproperlyConfigured("Set TTHM_HOST to a single hostname.")
ALLOWED_HOSTS = [HOST]
ACCOUNT_DEFAULT_HTTP_PROTOCOL = "http" if LOCAL else "https"

ROOT_URLCONF = "tthm.admin_urls" if ADMIN_SITE else "tthm.urls"
WSGI_APPLICATION = "tthm.wsgi.application"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "tthm.apps.SiteConfig",
    "allauth",
    "allauth.account",
    "allauth.headless",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.csp.ContentSecurityPolicyMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "tthm.middleware.ResponsePolicy",
    "tthm.middleware.RequestLimits",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "tthm.middleware.RequestThrottle",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "tthm.middleware.AccountAccess",
]
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]
AUTH_USER_MODEL = "tthm.User"
AUTHENTICATION_BACKENDS = ["allauth.account.auth_backends.AuthenticationBackend"]

DATABASES = {"default": {
    "ENGINE": "django.db.backends.postgresql",
    "NAME": os.environ.get("TTHM_DB_NAME", "tthm"),
    "HOST": os.environ.get("TTHM_DB_HOST", "127.0.0.1"),
    "PORT": os.environ.get("TTHM_DB_PORT", "5432"),
    "USER": required("TTHM_DB_USER"),
    "PASSWORD": required("TTHM_DB_PASSWORD"),
    "OPTIONS": {
        "sslmode": os.environ.get("TTHM_DB_SSLMODE", "disable" if LOCAL else "verify-full"),
        "connect_timeout": 5,
        "options": "-c statement_timeout=5000 -c lock_timeout=1500",
    },
}}
if not LOCAL and DATABASES["default"]["OPTIONS"]["sslmode"] != "verify-full":
    raise ImproperlyConfigured("Production PostgreSQL connections require verify-full.")

LANGUAGE_CODE = "ru"
TIME_ZONE = "UTC"
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
DATA_UPLOAD_MAX_MEMORY_SIZE = 16384
DATA_UPLOAD_MAX_NUMBER_FIELDS = 32
DATA_UPLOAD_MAX_NUMBER_FILES = 0

if ADMIN_SITE and LOCAL:
    SESSION_ENGINE = "tthm.operator_sessions"

SESSION_COOKIE_NAME = ("local_" if LOCAL else "__Host-") + ("tthm_admin" if ADMIN_SITE else "tthm_session")
CSRF_COOKIE_NAME = ("local_" if LOCAL else "__Host-") + ("tthm_admin_csrf" if ADMIN_SITE else "tthm_csrf")
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = not LOCAL
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 8 * 60 * 60
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SECURE_SSL_REDIRECT = not LOCAL
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_HSTS_SECONDS = 0 if LOCAL else 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = not LOCAL and os.environ.get("TTHM_HSTS_SUBDOMAINS") == "1"
SECURE_HSTS_PRELOAD = SECURE_HSTS_INCLUDE_SUBDOMAINS and os.environ.get("TTHM_HSTS_PRELOAD") == "1"
SECURE_REFERRER_POLICY = "no-referrer"
X_FRAME_OPTIONS = "DENY"
SECURE_CSP = {
    "default-src": [CSP.NONE],
    "script-src": [CSP.NONE],
    "worker-src": [CSP.NONE],
    "frame-src": [CSP.NONE],
    "object-src": [CSP.NONE],
    "style-src": [CSP.SELF],
    "font-src": [CSP.SELF],
    "img-src": [CSP.SELF],
    "connect-src": [CSP.SELF],
    "form-action": [CSP.SELF],
    "frame-ancestors": [CSP.NONE],
    "base-uri": [CSP.NONE],
}

AUTH_FROZEN = os.environ.get("TTHM_FREEZE_ACCOUNT_RECOVERY") == "1"
COMPROMISED_PASSWORD_FILE = os.environ.get("TTHM_COMPROMISED_PASSWORD_FILE", "")
ACCOUNT_LOGIN_METHODS = {"username"}
ACCOUNT_SIGNUP_FIELDS = ["username*", "email*", "password1*", "password2*"]
ACCOUNT_ADAPTER = "tthm.accounts.AccountAdapter"
ACCOUNT_USERNAME_VALIDATORS = "tthm.accounts.username_validators"
ACCOUNT_PRESERVE_USERNAME_CASING = False
ACCOUNT_EMAIL_VERIFICATION = "mandatory"
ACCOUNT_EMAIL_VERIFICATION_BY_CODE_ENABLED = True
ACCOUNT_EMAIL_VERIFICATION_BY_CODE_TIMEOUT = 600
ACCOUNT_EMAIL_VERIFICATION_BY_CODE_MAX_ATTEMPTS = 3
ACCOUNT_PASSWORD_RESET_BY_CODE_ENABLED = True
ACCOUNT_PASSWORD_RESET_BY_CODE_TIMEOUT = 600
ACCOUNT_PASSWORD_RESET_BY_CODE_MAX_ATTEMPTS = 3
ACCOUNT_UNIQUE_EMAIL = True
ACCOUNT_PREVENT_ENUMERATION = True
ACCOUNT_LOGOUT_ON_PASSWORD_CHANGE = True
ACCOUNT_SESSION_REMEMBER = False
ACCOUNT_LOGIN_ON_PASSWORD_RESET = False
HEADLESS_CLIENTS = ("browser",)
LOGIN_URL = "account_login"
LOGIN_REDIRECT_URL = "/account"
ACCOUNT_LOGOUT_REDIRECT_URL = "/"
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "tthm.accounts.PasswordLength"},
    {"NAME": "tthm.accounts.CompromisedPassword"},
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
]

if LOCAL:
    MAILERS = {"default": {
        "BACKEND": "django.core.mail.backends.filebased.EmailBackend",
        "OPTIONS": {"file_path": os.environ.get("TTHM_LOCAL_EMAIL_DIR", "/tmp/tthm-mail")},
    }}
elif not ADMIN_SITE:
    DEFAULT_FROM_EMAIL = required("TTHM_FROM_EMAIL")
    MAILERS = {"default": {
        "BACKEND": "django.core.mail.backends.smtp.EmailBackend",
        "OPTIONS": {
            "host": required("TTHM_SMTP_HOST"),
            "username": required("TTHM_SMTP_USER"),
            "password": required("TTHM_SMTP_PASSWORD"),
            "port": int(os.environ.get("TTHM_SMTP_PORT", "587")),
            "use_tls": True,
            "timeout": 5,
        },
    }}

GATEWAY_SECRET = ""
OPERATOR_SUBJECTS = ()
if ADMIN_SITE:
    OPERATOR_SUBJECTS = tuple(required("TTHM_OPERATORS").split())
    if not LOCAL:
        GATEWAY_SECRET = required("TTHM_GATEWAY_SECRET")
        if len(GATEWAY_SECRET) < 48:
            raise ImproperlyConfigured("Set a high-entropy TTHM_GATEWAY_SECRET.")

CSRF_FAILURE_VIEW = "tthm.views.csrf_failure"

if ADMIN_SITE and not LOCAL:
    MIDDLEWARE = [entry for entry in MIDDLEWARE if entry not in {
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "django.contrib.messages.middleware.MessageMiddleware",
        "tthm.middleware.AccountAccess",
    }]

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"security": {"class": "logging.StreamHandler"}},
    "loggers": {"tthm.security": {"handlers": ["security"], "level": "INFO", "propagate": False}},
}
