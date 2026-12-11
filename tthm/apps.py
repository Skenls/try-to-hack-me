import logging

from django.apps import AppConfig
from django.conf import settings
from django.contrib.auth.signals import user_logged_in, user_login_failed

log = logging.getLogger("tthm.security")


def record_failed_login(sender, **kwargs):
    log.info("login_failed")


def record_password_reset(sender, **kwargs):
    log.info("password_reset_completed")


class SiteConfig(AppConfig):
    name = "tthm"

    def ready(self):
        from allauth.account.signals import password_reset

        from .accounts import compromised_hashes
        from .middleware import record_login

        compromised_hashes(settings.COMPROMISED_PASSWORD_FILE)
        user_logged_in.connect(record_login, dispatch_uid="tthm_record_login")
        user_login_failed.connect(record_failed_login, dispatch_uid="tthm_record_failed_login")
        password_reset.connect(record_password_reset, dispatch_uid="tthm_record_password_reset")
