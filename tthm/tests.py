import hashlib
import json
import secrets
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from unittest.mock import Mock, patch

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import Client, RequestFactory, TestCase, TransactionTestCase, override_settings

from .accounts import AccountAdapter, CompromisedPassword
from .middleware import RequestThrottle, client_bucket, session_reference
from .models import AuditEvent, Moderation, OperatorSession, Post, User
from .operator import operator_subject
from .operator_sessions import SessionStore
from .wsgi import application

PASSWORD = "Test fixture phrase 619!"
NEW_PASSWORD = "Another fixture phrase 815!"


class SiteTests(TestCase):
    def make_account(self, username="participant"):
        return User.objects.create_user(username=username, password=PASSWORD)

    def csrf(self, client):
        token = secrets.token_hex(16)
        client.cookies[settings.CSRF_COOKIE_NAME] = token
        return {"HTTP_X_CSRFTOKEN": token}

    def test_public_pages_and_navigation(self):
        for path in ("/", "/posts", "/rules", "/ranking", "/about", "/login", "/register"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])
        self.assertRedirects(self.client.get("/admin"), "http://localhost:8001/admin/", fetch_redirect_response=False)
        self.assertRedirects(self.client.get("/admin/"), "http://localhost:8001/admin/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/_allauth/app/v1/auth/session").status_code, 404)
        self.assertEqual(self.client.get("/_allauth/browser/v1/account/email").status_code, 404)

    def test_signup_with_csrf_without_email_then_login_and_logout(self):
        browser = Client(enforce_csrf_checks=True, REMOTE_ADDR="127.0.0.53")
        for username in ("New_Account", "Next_Account"):
            form = browser.get("/register")
            self.assertNotContains(form, 'name="email"')
            self.assertEqual(form.headers["Referrer-Policy"], "same-origin")
            token = browser.cookies[settings.CSRF_COOKIE_NAME].value
            response = browser.post("/register", {
                "username": username,
                "password1": PASSWORD,
                "password2": PASSWORD,
            }, HTTP_ORIGIN="http://testserver", HTTP_X_CSRFTOKEN=token)
            self.assertRedirects(response, "/account", fetch_redirect_response=False)
            self.assertEqual(browser.get("/api/v1/me").json(),
                             {"username": username.lower(), "display_name": ""})
            self.assertEqual(User.objects.get(username=username.lower()).email, "")
            self.assertEqual(browser.get("/logout").status_code, 405)
            token = browser.cookies[settings.CSRF_COOKIE_NAME].value
            self.assertEqual(browser.post("/logout", HTTP_X_CSRFTOKEN=token).status_code, 302)
        self.assertEqual(browser.get("/api/v1/me").status_code, 401)
        token = browser.cookies[settings.CSRF_COOKIE_NAME].value
        response = browser.post("/login", {"login": "new_account", "password": PASSWORD},
                                HTTP_ORIGIN="http://testserver", HTTP_X_CSRFTOKEN=token)
        self.assertRedirects(response, "/account", fetch_redirect_response=False)

    def test_browser_api_signup_without_email(self):
        browser = Client(enforce_csrf_checks=True)
        response = browser.post("/_allauth/browser/v1/auth/signup",
                                {"username": "api_new", "password": PASSWORD},
                                content_type="application/json", **self.csrf(browser))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(browser.get("/api/v1/me").json(),
                         {"username": "api_new", "display_name": ""})

    def test_signed_in_user_can_change_password(self):
        user = self.make_account()
        old = Client()
        old.force_login(user)
        self.client.force_login(user)
        response = self.client.post("/account/password", {
            "oldpassword": PASSWORD, "password1": NEW_PASSWORD, "password2": NEW_PASSWORD,
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(old.get("/api/v1/me").status_code, 401)
        user.refresh_from_db()
        self.assertTrue(user.check_password(NEW_PASSWORD))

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
        self.assertEqual(response.json(), {"username": user.username, "display_name": "Имя"})
        other.refresh_from_db()
        self.assertEqual(other.display_name, "")

    def test_browser_documents_disallow_third_party_execution(self):
        response = self.client.get("/")
        for directive in ("script-src", "worker-src", "frame-src", "object-src", "frame-ancestors", "connect-src"):
            self.assertIn(f"{directive} 'none'", response.headers["Content-Security-Policy"])
        self.assertIn("report-to tthm-csp", response.headers["Content-Security-Policy"])
        self.assertIn("report-uri /_security/csp", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Reporting-Endpoints"], 'tthm-csp="/_security/csp"')
        self.assertEqual(response.headers["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertEqual(response.headers["Cross-Origin-Opener-Policy"], "same-origin")

    def test_csp_reports_have_bounded_input_and_no_session_side_effects(self):
        browser = Client(enforce_csrf_checks=True)
        browser.force_login(self.make_account())
        route = "/_security/csp"
        legacy = {"csp-report": {"effective-directive": "script-src", "document-uri": "https://example.test/?private"}}
        modern = {"type": "csp-violation", "body": {"effectiveDirective": "connect-src", "sample": "private"}}
        with self.assertNumQueries(0), self.assertLogs("tthm.security") as events:
            self.assertEqual(browser.post(route, json.dumps(legacy), content_type="application/csp-report").status_code, 204)
            self.assertEqual(browser.post(route, json.dumps([modern]), content_type="application/reports+json").status_code, 204)
            self.assertEqual(browser.post(route, json.dumps([modern] * 11), content_type="application/reports+json").status_code, 400)
            self.assertEqual(browser.post(route, b" " * 8193, content_type="application/csp-report").status_code, 413)
            self.assertEqual(browser.post(route, legacy, content_type="application/json").status_code, 415)
            self.assertEqual(browser.get(route).status_code, 405)
        self.assertEqual(len(events.output), 2)
        self.assertIn("script-src", events.output[0])
        self.assertIn("connect-src", events.output[1])
        self.assertNotIn("private", " ".join(events.output))
        self.assertEqual(browser.get("/api/v1/me").status_code, 200)

    def test_clients_behind_one_nat_keep_registration_and_account_access(self):
        headers = {"REMOTE_ADDR": "192.0.2.56"}
        for index in range(3):
            browser = Client(enforce_csrf_checks=True)
            username = f"shared-nat-{index}"
            response = browser.post("/_allauth/browser/v1/auth/signup", {"username": username, "password": PASSWORD},
                                    content_type="application/json", **(headers | self.csrf(browser)))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(browser.get("/api/v1/me", **headers).json()["username"], username)

    def test_operator_can_revoke_one_public_session_by_audit_reference(self):
        user = self.make_account()
        target, remaining = Client(), Client()
        target.force_login(user)
        remaining.force_login(user)
        raw_key = target.cookies[settings.SESSION_COOKIE_NAME].value
        with self.assertLogs("tthm.security") as events:
            self.assertEqual(target.patch("/api/v1/me", {"display_name": "Test"},
                                          content_type="application/json").status_code, 200)
        reference = json.loads(events.output[-1].split(":", 2)[2])["session_ref"]
        self.assertEqual(reference, session_reference(raw_key))
        self.assertNotIn(raw_key, " ".join(events.output))

        with connection.cursor() as cursor:
            cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = 'tthm_response'")
            if not cursor.fetchone():
                cursor.execute("CREATE ROLE tthm_response NOINHERIT")
            cursor.execute(Path(settings.BASE_DIR, "deploy", "response-permissions.sql").read_text())
            cursor.execute("SET LOCAL ROLE tthm_response")
            cursor.execute("SELECT has_table_privilege(current_user, 'django_session', 'SELECT, DELETE')")
            self.assertEqual(cursor.fetchone(), (False,))
            for result in (True, False):
                cursor.execute("SELECT public.tthm_revoke_session(decode(%s, 'hex'))", [reference])
                self.assertEqual(cursor.fetchone(), (result,))
            cursor.execute("RESET ROLE")

        self.assertEqual(target.get("/api/v1/me").status_code, 401)
        self.assertEqual(remaining.get("/api/v1/me").status_code, 200)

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

    def test_public_posts_require_login_and_escape_content(self):
        self.assertEqual(self.client.post("/posts", {"text": "Guest post"}).status_code, 403)
        user = self.make_account()
        self.client.force_login(user)
        self.assertEqual(self.client.post("/posts", {"text": "<script>sample</script>"}).status_code, 302)
        response = self.client.get("/posts")
        self.assertContains(response, "&lt;script&gt;sample&lt;/script&gt;")
        self.assertNotContains(response, "<script>sample</script>")

    def test_password_recovery_routes_are_closed(self):
        self.assertNotContains(self.client.get("/login"), "/login/recover")
        paths = ("/login/recover", "/register/verify",
                 "/_allauth/browser/v1/auth/password/request", "/_allauth/browser/v1/auth/password/reset",
                 "/_allauth/browser/v1/auth/email/verify")
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 404)
                self.assertEqual(self.client.post(path).status_code, 404)

    @override_settings(LOCAL=False, SECURE_SSL_REDIRECT=False)
    def test_production_public_app_has_no_admin_entrypoint(self):
        self.assertEqual(self.client.get("/admin/").status_code, 404)

    def test_local_alias_redirects_to_canonical_host(self):
        response = self.client.get("/register", HTTP_HOST="localhost:8000")
        self.assertRedirects(response, "http://127.0.0.1:8000/register", fetch_redirect_response=False)

    def test_login_limiter_uses_the_field_expected_by_each_entry_point(self):
        requests = RequestFactory()
        throttle = RequestThrottle(lambda request: None)
        form = requests.post("/login", {"login": "Form_User", "username": "unused"})
        api = requests.post("/_allauth/browser/v1/auth/login",
                            json.dumps({"username": "Api_User", "login": "unused"}),
                            content_type="application/json")
        for request, identity in ((form, "form_user"), (api, "api_user")):
            with self.subTest(path=request.path), patch("tthm.middleware.limit", return_value=True) as limit:
                self.assertIsNone(throttle.process_view(request, None, (), {}))
                limit.assert_any_call("login:identity", f"127.0.0.1|{identity}", 10, 60)

    def test_allauth_login_budget_distinguishes_client_ips(self):
        requests = RequestFactory()
        adapter = AccountAdapter()
        form = requests.post("/login", REMOTE_ADDR="192.0.2.1")
        other = requests.post("/login", REMOTE_ADDR="192.0.2.2")
        first_key = adapter._get_login_attempts_cache_key(form, username="Form_User")
        self.assertEqual(adapter._get_login_attempts_cache_key(form, username="form_user"), first_key)
        self.assertNotEqual(adapter._get_login_attempts_cache_key(other, username="form_user"), first_key)

    def test_local_static_headers_match_html_policy(self):
        response = self.client.get("/static/tthm/icon.png")
        self.assertTrue(b"".join(response.streaming_content))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Server"], "TTHM")

    def test_browser_api_password_change_reauthentication_and_logout(self):
        user = self.make_account()
        browser = Client(enforce_csrf_checks=True, REMOTE_ADDR="192.0.2.10")
        browser.force_login(user)
        prefix = "/_allauth/browser/v1/"
        response = browser.post(prefix + "auth/reauthenticate", {"password": PASSWORD},
                                content_type="application/json", **self.csrf(browser))
        self.assertEqual(response.status_code, 200)
        response = browser.post(prefix + "account/password/change",
                                {"current_password": PASSWORD, "new_password": NEW_PASSWORD},
                                content_type="application/json", **self.csrf(browser))
        self.assertIn(response.status_code, {200, 401})
        user.refresh_from_db()
        self.assertTrue(user.check_password(NEW_PASSWORD))
        browser.force_login(user)
        self.assertEqual(browser.delete(prefix + "auth/session", **self.csrf(browser)).status_code, 401)
        self.assertEqual(browser.get("/api/v1/me").status_code, 401)

    def test_browser_pages_for_existing_account(self):
        self.client.force_login(self.make_account())
        for path in ("/account/password", "/account/reauthenticate"):
            self.assertEqual(self.client.get(path).status_code, 200)
        self.client.logout()
        self.assertEqual(self.client.get("/account/inactive").status_code, 200)

    def test_compromised_passwords_are_checked_offline(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "hashes"
            path.write_text(hashlib.sha256(PASSWORD.encode()).hexdigest() + "\n", encoding="ascii")
            with override_settings(COMPROMISED_PASSWORD_FILE=str(path)):
                validator = CompromisedPassword()
                with self.assertRaises(ValidationError) as raised:
                    validator.validate(PASSWORD)
                self.assertEqual(raised.exception.code, "password_compromised")
                validator.validate(NEW_PASSWORD)

    def test_expired_account_sessions_are_revoked(self):
        user = self.make_account()
        for field, age in (("started", 8 * 3600), ("seen", 30 * 60)):
            with self.subTest(field=field):
                self.client.force_login(user)
                session = self.client.session
                session[field] = int(time()) - age
                session.save()
                self.assertEqual(self.client.get("/api/v1/me").status_code, 401)
                self.assertNotIn("_auth_user_id", self.client.session)

    @override_settings(LOCAL=True, OPERATOR_SUBJECTS=("fixture",))
    def test_expired_local_operator_session_is_deleted(self):
        request = RequestFactory().get("/admin/")
        request.session = SessionStore()
        request.session["operator"] = "fixture"
        request.session["operator_started"] = int(time()) - 900
        request.session.save()
        key = request.session.session_key
        self.assertIsNone(operator_subject(request))
        self.assertFalse(OperatorSession.objects.filter(session_key=key).exists())

    def test_blocked_account_does_not_confirm_a_valid_password(self):
        user = self.make_account()
        Moderation.objects.create(account=user, blocked=True)
        for password in (PASSWORD, NEW_PASSWORD):
            response = self.client.post("/login", {"login": user.username, "password": password})
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.context["form"].errors)
        self.assertEqual(self.client.get("/api/v1/me").status_code, 401)

    @override_settings(LOCAL=False)
    def test_local_provisioning_refuses_nonlocal_settings(self):
        with self.assertRaisesMessage(CommandError, "only to the local Compose database"):
            call_command("provision_local_db", stdout=StringIO())

    def test_rejected_csrf_does_not_consume_signup_quota(self):
        browser = Client(enforce_csrf_checks=True)
        with patch("tthm.middleware.limit") as limit:
            self.assertEqual(browser.post("/register", {"username": "sample"}).status_code, 403)
        limit.assert_not_called()

    def test_ipv6_budget_is_shared_across_one_subnet(self):
        requests = RequestFactory()
        first = requests.get("/posts", REMOTE_ADDR="2001:db8:1::1")
        second = requests.get("/posts", REMOTE_ADDR="2001:db8:1::2")
        third = requests.get("/posts", REMOTE_ADDR="2001:db8:2::1")
        self.assertEqual(client_bucket(first), client_bucket(second))
        self.assertNotEqual(client_bucket(first), client_bucket(third))

    def test_same_site_origin_is_rejected_for_account_api(self):
        self.assertEqual(self.client.get("/api/v1/csrf", HTTP_SEC_FETCH_SITE="same-site").status_code, 403)
        self.assertEqual(self.client.get("/posts", HTTP_SEC_FETCH_SITE="same-site").status_code, 200)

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
    def test_incident_switch_freezes_signup(self):
        for path in ("/register", "/_allauth/browser/v1/auth/signup"):
            with self.subTest(path=path):
                self.assertEqual(self.client.post(path).status_code, 503)
        self.assertEqual(self.client.get("/login").status_code, 200)


class WsgiTests(TransactionTestCase):
    def test_chunked_wsgi_body_is_limited_and_valid_payload_is_preserved(self):
        account = User.objects.create_user(username="participant", password=PASSWORD)
        self.client.force_login(account)
        token = secrets.token_hex(16)
        self.client.cookies[settings.CSRF_COOKIE_NAME] = token
        cookies = self.client.cookies.output(header="", sep=";").strip()
        payload = b'{"display_name":"chunked"}'
        limit = settings.DATA_UPLOAD_MAX_MEMORY_SIZE
        for size, status, expected in (
            (limit, 200, {"username": "participant", "display_name": "chunked"}),
            (limit + 1, 413, {"error": "too_large"}),
        ):
            with self.subTest(size=size):
                environ = RequestFactory().patch(
                    "/api/v1/me", CONTENT_TYPE="application/json", HTTP_COOKIE=cookies,
                    HTTP_X_CSRFTOKEN=token, HTTP_TRANSFER_ENCODING="chunked",
                ).environ
                environ["wsgi.input"] = BytesIO(payload.ljust(size))
                environ["wsgi.input_terminated"] = True
                start_response = Mock()
                response = application(environ, start_response)
                try:
                    self.assertEqual(int(start_response.call_args.args[0].split()[0]), status)
                    self.assertEqual(json.loads(b"".join(response)), expected)
                finally:
                    response.close()
