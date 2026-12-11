import os
from time import time

from django import forms
from django.conf import settings
from django.contrib.auth.hashers import check_password
from django.db import connection, transaction
from django.db.models.functions import Lower
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.crypto import constant_time_compare
from django.utils.timezone import now
from django.views.decorators.http import require_POST, require_safe

from .feed import post_feed
from .middleware import security_event
from .models import Moderation, Post, User


def operator_subject(request):
    if settings.LOCAL:
        subject = request.session.get("operator")
        if subject and int(time()) - request.session.get("operator_started", 0) >= 900:
            request.session.flush()
            return None
    else:
        if not constant_time_compare(request.META.get("HTTP_X_TTHM_GATEWAY", ""), settings.GATEWAY_SECRET):
            return None
        subject = request.META.get("HTTP_X_TTHM_OPERATOR")
    return subject if subject in settings.OPERATOR_SUBJECTS else None


class OperatorLogin(forms.Form):
    password = forms.CharField(
        label="Пароль оператора", max_length=128,
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}),
    )


@require_safe
def dashboard(request):
    operator = operator_subject(request)
    if not operator:
        if settings.LOCAL:
            return render(request, "board/operator_login.html", {"form": OperatorLogin()})
        return HttpResponseForbidden()
    search = request.GET.get("q", "")[:20]
    after = request.GET.get("after", "")
    query = User.objects.values("id", "username", "display_name").order_by("pk")
    if search:
        query = query.alias(normalized_login=Lower("username")).filter(normalized_login__startswith=search.lower())
    if after.isascii() and after.isdecimal() and len(after) <= 18:
        query = query.filter(pk__gt=int(after))
    rows = list(query[:26])
    accounts = rows[:25]
    blocked = set(Moderation.objects.filter(
        account_id__in=[account["id"] for account in accounts], blocked=True,
    ).values_list("account_id", flat=True))
    for account in accounts:
        account["blocked"] = account["id"] in blocked

    post_before = request.GET.get("posts_before", "")
    post_cursor = int(post_before) if post_before.isascii() and post_before.isdecimal() and len(post_before) <= 18 else None
    posts, next_post = post_feed(post_cursor)
    return render(request, "board/operator.html", {
        "accounts": accounts, "posts": posts, "search": search, "local": settings.LOCAL,
        "next_account": accounts[-1]["id"] if len(rows) > 25 else None, "next_post": next_post,
    })


@require_POST
def local_login(request):
    if not settings.LOCAL:
        return HttpResponseForbidden()
    form = OperatorLogin(request.POST)
    password_hash = os.environ.get("TTHM_LOCAL_OPERATOR_PASSWORD_HASH", "")
    if not form.is_valid() or not password_hash or not check_password(form.cleaned_data["password"], password_hash):
        security_event(request, "operator_login_denied")
        form.add_error(None, "Вход не выполнен.")
        return render(request, "board/operator_login.html", {"form": form}, status=403)
    request.session.cycle_key()
    request.session.set_expiry(900)
    request.session["operator"] = settings.OPERATOR_SUBJECTS[0]
    request.session["operator_started"] = int(time())
    return redirect("dashboard")


@require_POST
def local_logout(request):
    if not settings.LOCAL:
        return HttpResponseForbidden()
    request.session.flush()
    return redirect("dashboard")


@require_POST
def moderate(request, pk, action):
    operator = operator_subject(request)
    if not operator:
        return HttpResponseForbidden()
    with transaction.atomic():
        if action == "delete-post":
            count, _ = Post.objects.filter(pk=pk).delete()
            if not count:
                raise Http404
        else:
            get_object_or_404(User.objects.only("pk"), pk=pk)
            state, _ = Moderation.objects.get_or_create(account_id=pk)
            state = Moderation.objects.select_for_update().get(pk=state.pk)
            if action != "revoke":
                state.blocked = action == "block"
            state.generation += 1
            state.save(update_fields=["blocked", "generation"])
        # Avoid RETURNING: the operator role can append to the audit table only.
        with connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO tthm_auditevent (operator, action, target, created_at) VALUES (%s, %s, %s, %s)",
                [operator, action, pk, now()],
            )
    security_event(request, "operator_action_committed", operator=operator, action=action, target=pk)
    return redirect("dashboard")
