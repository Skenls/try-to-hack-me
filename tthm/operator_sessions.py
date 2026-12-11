from django.contrib.sessions.backends.db import SessionStore as DatabaseSessionStore

from .models import OperatorSession


class SessionStore(DatabaseSessionStore):
    @classmethod
    def get_model_class(cls):
        return OperatorSession
