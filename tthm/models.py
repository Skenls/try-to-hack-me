from django.contrib.postgres.indexes import OpClass
from django.contrib.auth.models import AbstractUser
from django.contrib.sessions.base_session import AbstractBaseSession
from django.db import models
from django.db.models.functions import Lower


class User(AbstractUser):
    email = models.EmailField(blank=True)
    display_name = models.CharField(max_length=60, blank=True)

    class Meta:
        indexes = [
            models.Index(OpClass(Lower("username"), name="text_pattern_ops"), name="tthm_login_prefix_idx"),
        ]
        constraints = [
            models.UniqueConstraint(Lower("username"), name="tthm_unique_login"),
            models.UniqueConstraint(Lower("email"), condition=~models.Q(email=""), name="tthm_unique_email"),
        ]


class Moderation(models.Model):
    account = models.OneToOneField(User, primary_key=True, on_delete=models.CASCADE)
    blocked = models.BooleanField(default=False)
    generation = models.PositiveBigIntegerField(default=0)


class Post(models.Model):
    author = models.ForeignKey(User, on_delete=models.PROTECT)
    text = models.CharField(max_length=500)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-pk"]


class AuditEvent(models.Model):
    operator = models.CharField(max_length=200)
    action = models.CharField(max_length=32)
    target = models.PositiveBigIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)


class RateWindow(models.Model):
    bucket = models.CharField(max_length=64, primary_key=True)
    expires_at = models.DateTimeField(db_index=True)
    hits = models.PositiveIntegerField()


class OperatorSession(AbstractBaseSession):
    @classmethod
    def get_session_store_class(cls):
        from .operator_sessions import SessionStore

        return SessionStore
