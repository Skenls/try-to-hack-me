import logging

from django.apps import AppConfig
from django.conf import settings
from django.contrib.auth.signals import user_logged_in, user_login_failed

log = logging.getLogger("tthm.security")


def record_failed_login(sender, **kwargs):
    log.info("login_failed")


class SiteConfig(AppConfig):
    name = "tthm"

    def ready(self):
        from .accounts import compromised_hashes
        from .middleware import record_login

        compromised_hashes(settings.COMPROMISED_PASSWORD_FILE)
        user_logged_in.connect(record_login, dispatch_uid="tthm_record_login")
        user_login_failed.connect(record_failed_login, dispatch_uid="tthm_record_failed_login")
