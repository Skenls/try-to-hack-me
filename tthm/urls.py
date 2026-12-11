from allauth.account import views as account_views
from django.urls import include, path

from . import views

urlpatterns = [
    path("", views.page, {"section": "home"}, name="home"),
    path("posts", views.posts, name="posts"),
    path("rules", views.page, {"section": "rules"}, name="rules"),
    path("ranking", views.page, {"section": "ranking"}, name="ranking"),
    path("about", views.page, {"section": "about"}, name="about"),
    path("register", account_views.signup, name="account_signup"),
    path("register/verify", account_views.email_verification_sent, name="account_email_verification_sent"),
    path("login", account_views.login, name="account_login"),
    path("logout", views.sign_out, name="account_logout"),
    path("login/recover", account_views.password_reset, name="account_reset_password"),
    path("login/recover/verify", account_views.confirm_password_reset_code, name="account_confirm_password_reset_code"),
    path("login/recover/complete", account_views.complete_password_reset, name="account_complete_password_reset"),
    path("login/recover/done", account_views.password_reset_from_key_done, name="account_password_reset_completed"),
    path("account", views.account, name="account"),
    path("account/password", account_views.password_change, name="account_change_password"),
    path("account/inactive", account_views.account_inactive, name="account_inactive"),
    path("account/reauthenticate", account_views.reauthenticate, name="account_reauthenticate"),
    path("api/v1/csrf", views.csrf),
    path("api/v1/me", views.me),
    path("_allauth/", include("allauth.headless.urls")),
]
