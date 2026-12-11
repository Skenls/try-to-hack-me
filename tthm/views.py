import json

from allauth.account.decorators import verified_email_required
from django import forms
from django.contrib import messages
from django.core.exceptions import RequestDataTooBig
from django.http import HttpResponseForbidden, JsonResponse
from django.middleware.csrf import get_token
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_GET, require_http_methods, require_POST, require_safe

from .models import Post


class ProfileForm(forms.Form):
    display_name = forms.CharField(label="Отображаемое имя", max_length=60, required=False)


class PostForm(forms.Form):
    text = forms.CharField(
        label="Новый пост",
        max_length=500,
        widget=forms.Textarea(attrs={"rows": 4}),
    )


@require_safe
def page(request, section):
    return render(request, f"board/{section}.html", {"section": section})


def post_feed(cursor):
    query = Post.objects.select_related("author").only("id", "text", "created_at", "author__username")
    if cursor:
        query = query.filter(pk__lt=cursor)
    posts = list(query[:26])
    return posts[:25], posts[24].pk if len(posts) > 25 else None


def read_cursor(request):
    value = request.GET.get("before", "")
    if not value:
        return None
    if not value.isascii() or not value.isdecimal() or len(value) > 18 or int(value) < 1:
        raise ValueError
    return int(value)


def json_fields(request, allowed):
    if request.content_type != "application/json":
        return None, JsonResponse({"error": "unsupported_media_type"}, status=415)
    try:
        data = json.loads(request.body)
    except (ValueError, RecursionError, RequestDataTooBig):
        data = None
    if not isinstance(data, dict) or set(data) != allowed or not all(isinstance(value, str) for value in data.values()):
        return None, JsonResponse({"error": "invalid_request"}, status=400)
    return data, None


def verified(user):
    return user.emailaddress_set.filter(email__iexact=user.email, verified=True).exists()


@require_http_methods(["GET", "HEAD", "POST"])
def posts(request):
    user = request.user
    can_publish = user.is_authenticated and verified(user)
    form = PostForm(request.POST if request.method == "POST" else None)
    if request.method == "POST":
        if not can_publish:
            return HttpResponseForbidden()
        if form.is_valid():
            Post.objects.create(author=user, text=form.cleaned_data["text"])
            return redirect("posts")
    try:
        feed, next_cursor = post_feed(read_cursor(request))
    except ValueError:
        return render(request, "board/error.html", {"message": "Некорректный номер страницы."}, status=400)
    return render(request, "board/posts.html", {
        "section": "posts", "posts": feed, "next_cursor": next_cursor, "form": form,
        "can_publish": can_publish,
    })


@require_http_methods(["GET", "HEAD", "POST"])
@verified_email_required
def account(request):
    user = request.user
    form = ProfileForm(request.POST if request.method == "POST" else None,
                       initial={"display_name": user.display_name})
    if request.method == "POST" and form.is_valid():
        user.display_name = form.cleaned_data["display_name"]
        user.save(update_fields=["display_name"])
        messages.success(request, "Профиль сохранён.")
        return redirect("account")
    return render(request, "board/account.html", {"form": form})


@require_GET
def csrf(request):
    return JsonResponse({"csrf_token": get_token(request)})


@require_http_methods(["GET", "PATCH"])
def me(request):
    user = request.user
    if not user.is_authenticated:
        return JsonResponse({"error": "authentication_required"}, status=401)
    if not verified(user):
        return JsonResponse({"error": "verification_required"}, status=403)
    if request.method == "PATCH":
        data, failure = json_fields(request, {"display_name"})
        if failure is not None:
            return failure
        form = ProfileForm(data)
        if not form.is_valid():
            return JsonResponse({"error": "invalid_display_name"}, status=400)
        user.display_name = form.cleaned_data["display_name"]
        user.save(update_fields=["display_name"])
    return JsonResponse({"username": user.username, "email": user.email, "display_name": user.display_name})


@require_POST
def sign_out(request):
    from django.contrib.auth import logout

    logout(request)
    return redirect(reverse("home"))


def csrf_failure(request, reason=""):
    if request.path.startswith(("/api/", "/_allauth/")):
        return JsonResponse({"error": "csrf_failed"}, status=403)
    return render(request, "board/error.html", {"message": "Защитная проверка не пройдена. Обновите страницу."}, status=403)
