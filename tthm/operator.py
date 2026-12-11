import logging
import os
from time import time

from django import forms
from django.conf import settings
from django.contrib.auth.hashers import check_password
from django.db import transaction
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.crypto import constant_time_compare
from django.views.decorators.http import require_POST, require_safe

from .models import AuditEvent, Moderation, Post, User
from .views import post_feed

log = logging.getLogger("tthm.security")


def operator_subject(request):
    if settings.LOCAL:
        subject = request.session.get("operator")
        if int(time()) - request.session.get("operator_started", 0) >= 900:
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
        query = query.filter(username__istartswith=search)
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
        log.warning("operator_login_denied")
        form.add_error(None, "Вход не выполнен.")
        return render(request, "board/operator_login.html", {"form": form}, status=403)
    request.session.cycle_key()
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
        AuditEvent.objects.create(operator=operator, action=action, target=pk)
    log.warning("operator_action_committed action=%s target=%s", action, pk)
    return redirect("dashboard")
