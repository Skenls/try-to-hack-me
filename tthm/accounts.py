import hashlib
import re
from functools import lru_cache
from pathlib import Path

from allauth.account.adapter import DefaultAccountAdapter
from allauth.headless.adapter import DefaultHeadlessAdapter
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, PermissionDenied, ValidationError
from django.core.validators import RegexValidator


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
    with Path(file_name).open(encoding="ascii") as source:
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
        from .middleware import client_ip

        try:
            return client_ip(request)
        except ValueError as exc:
            raise PermissionDenied("Unable to determine client IP address") from exc

    def _get_login_attempts_cache_key(self, request, **credentials):
        # Keep allauth's failure threshold without an account-wide lockout.
        return f"{self.get_client_ip(request)}|{super()._get_login_attempts_cache_key(request, **credentials)}"

    def pre_login(self, request, user, **kwargs):
        from .middleware import moderation_for

        if moderation_for(user.pk)[0]:
            return self.respond_user_inactive(request, user)
        return super().pre_login(request, user, **kwargs)


class HeadlessAdapter(DefaultHeadlessAdapter):
    def serialize_user(self, user):
        data = super().serialize_user(user)
        data.pop("email", None)
        return data
