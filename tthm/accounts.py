import hashlib
import re
from functools import lru_cache
from pathlib import Path

from allauth.account.adapter import DefaultAccountAdapter
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.headless.adapter import DefaultHeadlessAdapter
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, PermissionDenied, ValidationError
from django.core.validators import RegexValidator
from django.db import IntegrityError, transaction


username_validators = [RegexValidator(
    r"\A[A-Za-z0-9_][A-Za-z0-9_-]{2,19}\Z",
    "Имя должно содержать 3–20 латинских букв, цифр, знаков _ или -.",
)]


class PasswordLength:
    def validate(self, password, user=None):
        if not 15 <= len(password) <= 128:
            raise ValidationError(self.get_help_text(), code="password_length")

    def get_help_text(self):
        return "Пароль должен содержать от 15 до 128 символов."


@lru_cache(maxsize=1)
def compromised_hashes(file_name):
    if not file_name:
        return frozenset()
    source_path = Path(file_name)
    if source_path.stat().st_size > 16 * 1024 * 1024:
        raise ImproperlyConfigured("Compromised password file exceeds 16 MiB.")
    with source_path.open(encoding="ascii") as source:
        hashes = frozenset(line.strip().lower() for line in source if line.strip())
    if not hashes or not all(re.fullmatch(r"[a-f0-9]{64}", digest) for digest in hashes):
        raise ImproperlyConfigured("Expected one SHA-256 digest per line.")
    return hashes


class CompromisedPassword:
    def validate(self, password, user=None):
        digest = hashlib.sha256(password.encode()).hexdigest()
        if digest in compromised_hashes(settings.COMPROMISED_PASSWORD_FILE):
            raise ValidationError("Этот пароль встречается в утечках.", code="password_compromised")

    def get_help_text(self):
        return "Выберите пароль, который не встречается в известных утечках."


class AccountAdapter(DefaultAccountAdapter):
    def get_client_ip(self, request):
        from .middleware import client_bucket

        try:
            return client_bucket(request)
        except ValueError as exc:
            raise PermissionDenied("Unable to determine client IP address") from exc

    def _get_login_attempts_cache_key(self, request, **credentials):
        # Keep allauth's failure threshold without an account-wide lockout.
        return f"{self.get_client_ip(request)}|{super()._get_login_attempts_cache_key(request, **credentials)}"

    def set_password(self, user, password):
        user.set_password(password)
        user.save(update_fields=["password"])

    def save_user(self, request, user, form, commit=True):
        from .middleware import error

        user = super().save_user(request, user, form, commit=False)
        if commit:
            try:
                with transaction.atomic():
                    user.save()
            except IntegrityError as exc:
                constraint = getattr(getattr(exc.__cause__, "diag", None), "constraint_name", None)
                if constraint not in {"tthm_user_username_key", "tthm_unique_login"}:
                    raise
                raise ImmediateHttpResponse(
                    error(request, "username_taken", "Это имя пользователя уже занято.", 409)
                ) from exc
        return user

    def authenticate(self, request, **credentials):
        from .middleware import moderation_for

        user = super().authenticate(request, **credentials)
        if user and moderation_for(user.pk)[0]:
            return None
        return user


class HeadlessAdapter(DefaultHeadlessAdapter):
    def serialize_user(self, user):
        data = super().serialize_user(user)
        data.pop("email", None)
        return data
