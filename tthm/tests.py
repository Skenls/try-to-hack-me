import re

import secrets
from allauth.account.models import EmailAddress
from django.conf import settings
from django.core import mail
from django.test import Client, TestCase, TransactionTestCase, override_settings

from .models import AuditEvent, Moderation, Post, User

PASSWORD = "Test fixture phrase 619!"
NEW_PASSWORD = "Another fixture phrase 815!"


class SiteTests(TestCase):
    def make_account(self, username="participant"):
        user = User.objects.create_user(username=username, email=f"{username}@example.test", password=PASSWORD)
        EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)
        return user

    def csrf(self, client):
        token = secrets.token_hex(16)
        client.cookies[settings.CSRF_COOKIE_NAME] = token
        return {"HTTP_X_CSRFTOKEN": token}

    def code(self):
        for line in mail.outbox[-1].body.splitlines():
            if re.fullmatch(r"[A-Z]{4}-[A-Z]{4}", line.strip()):
                return line.strip()
        self.fail("Email did not contain a verification code")

    def test_public_pages_and_navigation(self):
        for path in ("/", "/posts", "/rules", "/ranking", "/about", "/login", "/register", "/login/recover"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/admin/").status_code, 404)
        self.assertEqual(self.client.get("/_allauth/app/v1/auth/session").status_code, 404)
        self.assertEqual(self.client.get("/_allauth/browser/v1/account/email").status_code, 404)

    def test_signup_verify_login_and_logout(self):
        response = self.client.post("/register", {
            "username": "New_Account",
            "email": "new-account@example.test",
            "password1": PASSWORD,
            "password2": PASSWORD,
        })
        self.assertRedirects(response, "/register/verify", fetch_redirect_response=False)
        self.assertFalse(EmailAddress.objects.get(email="new-account@example.test").verified)
        self.assertEqual(self.client.get("/api/v1/me").status_code, 401)

        response = self.client.post("/register/verify", {"code": self.code()})
        self.assertRedirects(response, "/account", fetch_redirect_response=False)
        self.assertTrue(EmailAddress.objects.get(email="new-account@example.test").verified)
        self.assertEqual(self.client.get("/api/v1/me").json()["username"], "new_account")
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.assertEqual(self.client.post("/logout").status_code, 302)
        self.assertEqual(self.client.get("/api/v1/me").status_code, 401)
        self.assertEqual(self.client.post("/login", {"login": "new_account", "password": PASSWORD}).status_code, 302)
        self.assertEqual(self.client.get("/account").status_code, 200)

    def test_recovery_revokes_other_session_and_replay_fails(self):
        user = self.make_account()
        old = Client()
        old.force_login(user)
        self.assertEqual(old.get("/api/v1/me").status_code, 200)
        response = self.client.post("/login/recover", {"email": user.email})
        self.assertRedirects(response, "/login/recover/verify", fetch_redirect_response=False)
        code = self.code()
        response = self.client.post("/login/recover/verify", {"code": code})
        self.assertRedirects(response, "/login/recover/complete", fetch_redirect_response=False)
        response = self.client.post("/login/recover/complete", {"password1": NEW_PASSWORD, "password2": NEW_PASSWORD})
        self.assertRedirects(response, "/login/recover/done", fetch_redirect_response=False)
        self.assertEqual(old.get("/api/v1/me").status_code, 401)
        self.assertEqual(self.client.post("/login/recover/verify", {"code": code}).status_code, 302)
        self.assertEqual(self.client.post("/login", {"login": user.username, "password": NEW_PASSWORD}).status_code, 302)

    def test_profile_allowlist_and_csrf(self):
        user = self.make_account()
        other = self.make_account("another")
        browser = Client(enforce_csrf_checks=True)
        browser.force_login(user)
        self.assertEqual(browser.patch("/api/v1/me", {"display_name": "ok"}, content_type="application/json").status_code, 403)
        token = browser.get("/api/v1/csrf").json()["csrf_token"]
        headers = {"HTTP_X_CSRFTOKEN": token}
        response = browser.patch("/api/v1/me", {"display_name": "Имя", "id": other.pk}, content_type="application/json", **headers)
        self.assertEqual(response.status_code, 400)
        response = browser.patch("/api/v1/me", {"display_name": "Имя"}, content_type="application/json", **headers)
        self.assertEqual(response.json(), {"username": user.username, "email": user.email, "display_name": "Имя"})
        other.refresh_from_db()
        self.assertEqual(other.display_name, "")

    def test_browser_documents_disallow_third_party_execution(self):
        response = self.client.get("/")
        for directive in ("script-src", "worker-src", "frame-src", "object-src", "frame-ancestors"):
            self.assertIn(f"{directive} 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertEqual(response.headers["Cross-Origin-Opener-Policy"], "same-origin")

    def test_cross_site_requests_cannot_read_api_or_mutate_state(self):
        headers = {"HTTP_SEC_FETCH_SITE": "cross-site"}
        self.assertEqual(self.client.get("/", **headers).status_code, 200)
        for route in ("/api/v1/csrf", "/api/v1/me", "/_allauth/browser/v1/auth/session"):
            self.assertEqual(self.client.get(route, **headers).status_code, 403)
        self.assertEqual(self.client.post("/login", **headers).status_code, 403)

    def test_browser_api_requires_csrf_even_before_login(self):
        user = self.make_account()
        browser = Client(enforce_csrf_checks=True)
        route = "/_allauth/browser/v1/auth/login"
        payload = {"username": user.username, "password": PASSWORD}
        self.assertEqual(browser.post(route, payload, content_type="application/json").status_code, 403)
        response = browser.post(route, payload, content_type="application/json", **self.csrf(browser))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(browser.get("/api/v1/me").json()["username"], user.username)

    def test_public_posts_require_verification_and_escape_content(self):
        self.assertEqual(self.client.post("/posts", {"text": "Guest post"}).status_code, 403)
        user = self.make_account()
        self.client.force_login(user)
        self.assertEqual(self.client.post("/posts", {"text": "<script>sample</script>"}).status_code, 302)
        response = self.client.get("/posts")
        self.assertContains(response, "&lt;script&gt;sample&lt;/script&gt;")
        self.assertNotContains(response, "<script>sample</script>")

    def test_recovery_response_does_not_disclose_email(self):
        user = self.make_account()
        found = Client().post("/login/recover", {"email": user.email})
        missing = Client().post("/login/recover", {"email": "nobody@example.test"})
        self.assertEqual((found.status_code, found.url), (missing.status_code, missing.url))

    def test_login_throttle(self):
        for _ in range(10):
            response = self.client.post("/login", {"login": "not-registered", "password": PASSWORD})
            self.assertEqual(response.status_code, 200)
        response = self.client.post("/login", {"login": "not-registered", "password": PASSWORD})
        self.assertEqual(response.status_code, 429)

    def test_moderation_rejects_untrusted_access_and_revokes_sessions(self):
        user = self.make_account()
        post = Post.objects.create(author=user, text="Moderate me")
        self.client.force_login(user)
        operator = Client(enforce_csrf_checks=True)
        route = f"/admin/accounts/{user.pk}/block"
        with override_settings(ROOT_URLCONF="tthm.admin_urls", ADMIN_SITE=True,
                               LOCAL=False, OPERATOR_SUBJECTS=("operator-id",),
                               GATEWAY_SECRET="test-gateway-secret", SECURE_SSL_REDIRECT=False):
            proxy = {"HTTP_X_TTHM_CLIENT_IP": "127.0.0.1"}
            headers = dict(proxy, HTTP_X_TTHM_GATEWAY="test-gateway-secret", HTTP_X_TTHM_OPERATOR="operator-id")
            self.assertEqual(operator.get("/admin/", HTTP_X_TTHM_OPERATOR="operator-id").status_code, 403)
            self.assertEqual(operator.get("/admin/", **headers).status_code, 200)
            self.assertEqual(operator.post(route, **headers).status_code, 403)
            headers.update(self.csrf(operator))
            self.assertEqual(operator.post(route, **headers).status_code, 302)
            self.assertTrue(Moderation.objects.get(pk=user.pk).blocked)
            self.assertEqual(operator.post(f"/admin/posts/{post.pk}/delete", **headers).status_code, 302)
            self.assertFalse(Post.objects.filter(pk=post.pk).exists())
        self.assertEqual(self.client.get("/api/v1/me").status_code, 401)
        with override_settings(ROOT_URLCONF="tthm.admin_urls", ADMIN_SITE=True,
                               LOCAL=False, OPERATOR_SUBJECTS=("operator-id",),
                               GATEWAY_SECRET="test-gateway-secret", SECURE_SSL_REDIRECT=False):
            self.assertEqual(operator.post(f"/admin/accounts/{user.pk}/unblock", **headers).status_code, 302)
        self.assertEqual(self.client.get("/api/v1/me").status_code, 401)
        self.assertEqual(AuditEvent.objects.count(), 3)

    @override_settings(AUTH_FROZEN=True)
    def test_incident_switch_freezes_signup_and_recovery(self):
        for path in ("/register", "/login/recover",
                     "/_allauth/browser/v1/auth/signup", "/_allauth/browser/v1/auth/password/reset"):
            with self.subTest(path=path):
                self.assertEqual(self.client.post(path).status_code, 503)
        self.assertEqual(self.client.get("/login").status_code, 200)


class RecoveryConcurrencyTests(TransactionTestCase):
    def test_one_recovery_session_cannot_set_two_passwords(self):
        from concurrent.futures import ThreadPoolExecutor

        from django.db import connections

        user = User.objects.create_user(username="race-test", email="race@example.test", password=PASSWORD)
        EmailAddress.objects.create(user=user, email=user.email, primary=True, verified=True)
        client = Client()
        client.post("/login/recover", {"email": user.email})
        code = next(line.strip() for line in mail.outbox[-1].body.splitlines()
                    if re.fullmatch(r"[A-Z]{4}-[A-Z]{4}", line.strip()))
        client.post("/login/recover/verify", {"code": code})

        def reset(password):
            browser = Client()
            browser.cookies = client.cookies.copy()
            try:
                response = browser.post("/login/recover/complete", {"password1": password, "password2": password})
                return response.status_code, response.headers.get("Location")
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(reset, [NEW_PASSWORD, "Different fixture phrase 902!"]))
        self.assertEqual(outcomes.count((302, "/login/recover/done")), 1)
        self.assertFalse(any(status >= 400 for status, _ in outcomes))
