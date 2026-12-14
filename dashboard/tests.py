from datetime import timedelta

from axes.models import AccessAttempt
from django.conf import settings
from django.contrib.auth.hashers import check_password
from django.contrib.sessions.models import Session
from django.core import mail
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from oauth2_provider.models import get_application_model, get_refresh_token_model
from rest_framework.test import APIClient

from accounts.models import User
from clients.models import ClientLogoutConfig

from .models import AuditLog

PASSWORD = "correct-horse-battery-staple"


class DashboardTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.superuser = User.objects.create_superuser("root@example.com", PASSWORD)
        cls.staff = User.objects.create_user("staff@example.com", PASSWORD, is_staff=True, email_verified=True)
        cls.alice = User.objects.create_user("alice@example.com", PASSWORD, email_verified=True)
        cls.bob = User.objects.create_user("bob@example.com", PASSWORD)
        cls.app = get_application_model().objects.create(
            name="billing",
            client_id="billing-client",  # fixed: a random id could match ?search=
            client_type="confidential",
            authorization_grant_type="authorization-code",
            redirect_uris="https://billing.example.com/callback",
            algorithm="RS256",
        )

    def setUp(self):
        self.client = APIClient()

    def as_user(self, user):
        self.client.force_authenticate(user)
        return self.client

    def give_refresh_token(self, user):
        return get_refresh_token_model().objects.create(
            user=user, application=self.app, token=f"rt-{user.pk}"
        )


class PermissionTests(DashboardTestCase):
    def test_anonymous_gets_401(self):
        self.assertEqual(self.client.get(reverse("dashboard:stats")).status_code, 401)

    def test_normal_user_gets_403(self):
        self.assertEqual(self.as_user(self.alice).get(reverse("dashboard:stats")).status_code, 403)

    def test_staff_can_view(self):
        self.assertEqual(self.as_user(self.staff).get(reverse("dashboard:stats")).status_code, 200)

    def test_staff_can_edit_users(self):
        response = self.as_user(self.staff).patch(
            reverse("dashboard:user-detail", args=[self.alice.pk]), {"is_active": False}, format="json"
        )
        self.assertEqual(response.status_code, 200)

    def test_staff_can_act_on_superuser(self):
        response = self.as_user(self.staff).post(reverse("dashboard:user-logout", args=[self.superuser.pk]))
        self.assertEqual(response.status_code, 204)


    def test_admin_cannot_act_on_themselves(self):
        response = self.as_user(self.staff).post(reverse("dashboard:user-logout", args=[self.staff.pk]))
        self.assertEqual(response.status_code, 403)

    def test_admin_cannot_deactivate_themselves(self):
        response = self.as_user(self.superuser).patch(
            reverse("dashboard:user-detail", args=[self.superuser.pk]), {"is_active": False}, format="json"
        )
        self.assertEqual(response.status_code, 403)

    def test_inactive_staff_is_refused(self):
        self.staff.is_active = False
        self.staff.save()
        self.assertEqual(self.as_user(self.staff).get(reverse("dashboard:stats")).status_code, 403)


class StatsTests(DashboardTestCase):
    def test_user_counts(self):
        users = self.as_user(self.staff).get(reverse("dashboard:stats")).json()["users"]
        self.assertEqual(users["total"], 4)
        self.assertEqual(users["verified"], 3)
        self.assertEqual(users["unverified"], 1)
        self.assertEqual(users["staff"], 2)
        self.assertEqual(users["new_today"], 4)

    def test_signed_in_users_per_app(self):
        self.give_refresh_token(self.alice)
        apps = self.as_user(self.staff).get(reverse("dashboard:stats")).json()["apps"]
        self.assertEqual(apps["items"][0]["signed_in_users"], 1)


class UserListTests(DashboardTestCase):
    def test_search_and_filter(self):
        client = self.as_user(self.staff)
        results = client.get(reverse("dashboard:user-list"), {"search": "ALICE"}).json()["results"]
        self.assertEqual([u["email"] for u in results], ["alice@example.com"])
        results = client.get(reverse("dashboard:user-list"), {"email_verified": "false"}).json()["results"]
        self.assertEqual([u["email"] for u in results], ["bob@example.com"])

    def test_never_exposes_password(self):
        result = self.as_user(self.staff).get(reverse("dashboard:user-list")).json()["results"][0]
        self.assertNotIn("password", result)

    def test_shows_staff_status_only(self):
        result = self.as_user(self.staff).get(reverse("dashboard:user-list")).json()["results"][0]
        self.assertIn("is_staff", result)
        self.assertNotIn("is_superuser", result)

    def emails_for_role(self, role):
        params = {} if role is None else {"role": role}
        response = self.as_user(self.staff).get(reverse("dashboard:user-list"), params)
        return sorted(u["email"] for u in response.json()["results"])

    def test_role_filter(self):
        everyone = ["alice@example.com", "bob@example.com", "root@example.com", "staff@example.com"]
        self.assertEqual(self.emails_for_role(None), everyone)
        self.assertEqual(self.emails_for_role("all"), everyone)
        self.assertEqual(self.emails_for_role("staff"), ["root@example.com", "staff@example.com"])
        self.assertEqual(self.emails_for_role("non_staff"), ["alice@example.com", "bob@example.com"])

    def test_is_staff_filter(self):
        client = self.as_user(self.staff)
        staff = client.get(reverse("dashboard:user-list"), {"is_staff": "true"}).json()["results"]
        non_staff = client.get(reverse("dashboard:user-list"), {"is_staff": "false", "is_active": "true"}).json()["results"]
        self.assertEqual(sorted(u["email"] for u in staff), ["root@example.com", "staff@example.com"])
        self.assertEqual(sorted(u["email"] for u in non_staff), ["alice@example.com", "bob@example.com"])

    def test_unknown_role_is_400(self):
        response = self.as_user(self.staff).get(reverse("dashboard:user-list"), {"role": "boss"})
        self.assertEqual(response.status_code, 400)

    def test_detail_shows_signed_in_apps(self):
        self.give_refresh_token(self.alice)
        data = self.as_user(self.staff).get(reverse("dashboard:user-detail", args=[self.alice.pk])).json()
        self.assertEqual([a["name"] for a in data["signed_in_apps"]], ["billing"])
        self.assertFalse(data["locked_out"])


class UserUpdateTests(DashboardTestCase):
    def patch(self, user, data):
        return self.as_user(self.superuser).patch(
            reverse("dashboard:user-detail", args=[user.pk]), data, format="json"
        )

    def test_deactivate_revokes_tokens_and_ends_idp_session(self):
        token = self.give_refresh_token(self.alice)
        alice_browser = APIClient()
        alice_browser.force_login(self.alice)

        response = self.patch(self.alice, {"is_active": False})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["is_active"])
        token.refresh_from_db()
        self.assertIsNotNone(token.revoked)
        self.assertFalse(Session.objects.exists() and any(
            s.get_decoded().get("_auth_user_id") == str(self.alice.pk) for s in Session.objects.all()
        ))

    def test_change_is_audited(self):
        self.patch(self.alice, {"first_name": "Alice"})
        entry = AuditLog.objects.get()
        self.assertEqual(entry.action, AuditLog.Action.USER_UPDATED)
        self.assertEqual(entry.actor_email, "root@example.com")
        self.assertEqual(entry.changes, {"first_name": {"from": "", "to": "Alice"}})

    def test_cannot_change_protected_fields(self):
        self.patch(self.alice, {"is_superuser": True, "email": "x@example.com", "password": "x"})
        self.alice.refresh_from_db()
        self.assertFalse(self.alice.is_superuser)
        self.assertEqual(self.alice.email, "alice@example.com")
        self.assertTrue(self.alice.check_password(PASSWORD))
        self.assertFalse(AuditLog.objects.exists())

    def test_reactivate_user(self):
        User.objects.filter(pk=self.bob.pk).update(is_active=False)
        response = self.patch(self.bob, {"is_active": True})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["is_active"])

    def test_make_staff(self):
        response = self.patch(self.alice, {"is_staff": True})
        self.assertEqual(response.status_code, 200)
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.is_staff and self.alice.is_superuser)
        self.assertEqual(AuditLog.objects.get().changes, {"is_staff": {"from": False, "to": True}})

    def test_remove_staff_ends_admin_access(self):
        response = self.patch(self.staff, {"is_staff": False})
        self.assertEqual(response.status_code, 200)
        self.staff.refresh_from_db()
        self.assertFalse(self.staff.is_staff or self.staff.is_superuser)
        self.assertEqual(self.as_user(self.staff).get(reverse("dashboard:stats")).status_code, 403)

    def test_cannot_remove_own_staff(self):
        response = self.as_user(self.staff).patch(
            reverse("dashboard:user-detail", args=[self.staff.pk]), {"is_staff": False}, format="json"
        )
        self.assertEqual(response.status_code, 403)


class UserActionTests(DashboardTestCase):
    def post(self, name, user):
        return self.as_user(self.staff).post(reverse(f"dashboard:{name}", args=[user.pk]))

    def test_force_logout(self):
        token = self.give_refresh_token(self.alice)
        alice_browser = APIClient()
        alice_browser.force_login(self.alice)

        self.assertEqual(self.post("user-logout", self.alice).status_code, 204)

        token.refresh_from_db()
        self.assertIsNotNone(token.revoked)
        self.assertEqual(alice_browser.get(reverse("accounts:me")).status_code, 401)
        self.assertEqual(AuditLog.objects.get().action, AuditLog.Action.USER_FORCE_LOGOUT)

    def test_unlock(self):
        AccessAttempt.objects.create(
            username="alice@example.com", ip_address="10.0.0.1", user_agent="x",
            http_accept="*", path_info="/", get_data="", post_data="",
            failures_since_start=settings.AXES_FAILURE_LIMIT,
        )
        lockouts = self.as_user(self.staff).get(reverse("dashboard:lockouts")).json()
        self.assertEqual(lockouts["count"], 1)

        self.assertEqual(self.post("user-unlock", self.alice).status_code, 204)

        self.assertFalse(AccessAttempt.objects.exists())
        self.assertEqual(AuditLog.objects.get().action, AuditLog.Action.USER_UNLOCKED)

    def test_old_lockout_is_not_listed(self):
        attempt = AccessAttempt.objects.create(
            username="alice@example.com", ip_address="10.0.0.1", user_agent="x",
            http_accept="*", path_info="/", get_data="", post_data="",
            failures_since_start=settings.AXES_FAILURE_LIMIT,
        )
        AccessAttempt.objects.filter(pk=attempt.pk).update(
            attempt_time=timezone.now() - settings.AXES_COOLOFF_TIME - timedelta(minutes=1)
        )
        self.assertEqual(self.as_user(self.staff).get(reverse("dashboard:lockouts")).json()["count"], 0)

    def test_send_password_reset(self):
        self.assertEqual(self.post("user-password-reset", self.alice).status_code, 202)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["alice@example.com"])

    def set_password(self, user, password):
        return self.as_user(self.staff).post(
            reverse("dashboard:user-set-password", args=[user.pk]), {"new_password": password}, format="json"
        )

    def test_set_password(self):
        token = self.give_refresh_token(self.alice)
        alice_browser = APIClient()
        alice_browser.force_login(self.alice)

        self.assertEqual(self.set_password(self.alice, "a-brand-new-passphrase-9").status_code, 204)

        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password("a-brand-new-passphrase-9"))
        self.assertFalse(self.alice.check_password(PASSWORD))
        token.refresh_from_db()
        self.assertIsNotNone(token.revoked)
        self.assertEqual(alice_browser.get(reverse("accounts:me")).status_code, 401)
        entry = AuditLog.objects.get()
        self.assertEqual(entry.action, AuditLog.Action.USER_PASSWORD_SET)
        self.assertNotIn("a-brand-new-passphrase-9", str(entry.changes))

    def test_set_password_then_user_can_log_in(self):
        self.set_password(self.alice, "a-brand-new-passphrase-9")
        response = APIClient().post(
            reverse("accounts:login"), {"email": "alice@example.com", "password": "a-brand-new-passphrase-9"}, format="json"
        )
        self.assertEqual(response.status_code, 200)

    def test_weak_password_is_rejected(self):
        response = self.set_password(self.alice, "short")
        self.assertEqual(response.status_code, 400)
        self.assertIn("new_password", response.json()["errors"])
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password(PASSWORD))
        self.assertFalse(AuditLog.objects.exists())

    def test_cannot_set_own_password_here(self):
        response = self.as_user(self.staff).post(
            reverse("dashboard:user-set-password", args=[self.staff.pk]), {"new_password": "a-brand-new-passphrase-9"}, format="json"
        )
        self.assertEqual(response.status_code, 403)

    def test_unknown_user_is_404(self):
        response = self.as_user(self.staff).post(
            reverse("dashboard:user-logout", args=["00000000-0000-0000-0000-000000000000"])
        )
        self.assertEqual(response.status_code, 404)


class LoginActivityTests(DashboardTestCase):
    def test_successful_and_failed_logins_are_listed(self):
        browser = APIClient()
        browser.post(reverse("accounts:login"), {"email": "alice@example.com", "password": "wrong"}, format="json")
        browser.post(reverse("accounts:login"), {"email": "alice@example.com", "password": PASSWORD}, format="json")

        client = self.as_user(self.staff)
        ok = client.get(reverse("dashboard:login-activity")).json()
        failed = client.get(reverse("dashboard:login-activity"), {"result": "failed"}).json()
        self.assertEqual([r["username"] for r in ok["results"]], ["alice@example.com"])
        self.assertEqual([r["username"] for r in failed["results"]], ["alice@example.com"])


class ServiceTests(DashboardTestCase):
    url = "dashboard:service-list"
    NEW = {
        "name": "Reports",
        "redirect_uris": ["https://reports.example.com/callback"],
        "post_logout_redirect_uris": ["https://reports.example.com/"],
        "backchannel_logout_uri": "https://reports.example.com/backchannel-logout",
    }

    def register(self, **overrides):
        return self.as_user(self.staff).post(reverse(self.url), {**self.NEW, **overrides}, format="json")

    def test_only_admins_can_use_it(self):
        self.assertEqual(self.client.get(reverse(self.url)).status_code, 401)
        self.assertEqual(self.as_user(self.alice).get(reverse(self.url)).status_code, 403)
        self.assertEqual(self.as_user(self.alice).post(reverse(self.url), self.NEW, format="json").status_code, 403)

    def test_list_shows_services_without_secrets(self):
        self.give_refresh_token(self.alice)
        data = self.as_user(self.staff).get(reverse(self.url)).json()
        self.assertEqual(data["count"], 1)
        service = data["results"][0]
        self.assertEqual(service["name"], "billing")
        self.assertEqual(service["redirect_uris"], ["https://billing.example.com/callback"])
        self.assertEqual(service["backchannel_logout_uri"], "")
        self.assertEqual(service["signed_in_users"], 1)
        self.assertNotIn("client_secret", service)

    def test_register(self):
        response = self.register()
        self.assertEqual(response.status_code, 201)
        body = response.json()
        self.assertTrue(body["client_id"] and body["client_secret"])
        self.assertEqual(body["redirect_uris"], self.NEW["redirect_uris"])
        self.assertEqual(body["backchannel_logout_uri"], self.NEW["backchannel_logout_uri"])

        app = get_application_model().objects.get(client_id=body["client_id"])
        self.assertEqual(app.client_type, "confidential")
        self.assertEqual(app.authorization_grant_type, "authorization-code")
        self.assertEqual(app.algorithm, "RS256")
        self.assertTrue(app.skip_authorization)
        self.assertNotEqual(app.client_secret, body["client_secret"])           # stored hashed
        self.assertTrue(check_password(body["client_secret"], app.client_secret))
        self.assertEqual(app.logout_config.backchannel_logout_uri, self.NEW["backchannel_logout_uri"])

        entry = AuditLog.objects.get()
        self.assertEqual((entry.action, entry.target_label, entry.actor_email), (AuditLog.Action.SERVICE_REGISTERED, "Reports", "staff@example.com"))
        self.assertNotIn(body["client_secret"], str(entry.changes))

    def test_secret_is_not_shown_again(self):
        body = self.register().json()
        again = self.as_user(self.staff).get(reverse("dashboard:service-detail", args=[body["id"]])).json()
        self.assertNotIn("client_secret", again)

    def test_register_with_only_the_required_fields(self):
        response = self.register(post_logout_redirect_uris=[], backchannel_logout_uri="")
        self.assertEqual(response.status_code, 201)
        self.assertFalse(get_application_model().objects.get(name="Reports").post_logout_redirect_uris)
        self.assertFalse(ClientLogoutConfig.objects.filter(application__name="Reports").exists())

    def assertRejected(self, field, **overrides):
        response = self.register(**overrides)
        self.assertEqual(response.status_code, 400, response.content)
        self.assertIn(field, response.json()["errors"])
        self.assertFalse(get_application_model().objects.filter(name="Reports").exists())
        self.assertFalse(AuditLog.objects.exists())

    def test_validation(self):
        self.assertRejected("name", name="  ")
        self.assertRejected("name", name="BILLING")                                  # duplicate, any case
        self.assertRejected("redirect_uris", redirect_uris=[])
        self.assertRejected("redirect_uris", redirect_uris=["not a url"])
        self.assertRejected("redirect_uris", redirect_uris=["ftp://reports.example.com/cb"])
        self.assertRejected("redirect_uris", redirect_uris=["https://reports.example.com/cb#frag"])
        self.assertRejected("post_logout_redirect_uris", post_logout_redirect_uris=["javascript:alert(1)"])
        self.assertRejected("backchannel_logout_uri", backchannel_logout_uri="nope")

    def test_redirect_uri_errors_are_readable(self):
        def message(uri):
            return self.register(redirect_uris=[uri]).json()["errors"]["redirect_uris"][0]

        self.assertIn("must be a full URL starting with", message("ftp://reports.example.com/cb"))
        self.assertIn("can't contain a #fragment", message("https://reports.example.com/cb#frag"))
        self.assertNotIn("Validation error", message("ftp://reports.example.com/cb"))

    def test_duplicate_uris_are_collapsed(self):
        response = self.register(redirect_uris=["https://reports.example.com/cb", " https://reports.example.com/cb "])
        self.assertEqual(response.json()["redirect_uris"], ["https://reports.example.com/cb"])

    def test_edit(self):
        body = self.register().json()
        url = reverse("dashboard:service-detail", args=[body["id"]])
        response = self.as_user(self.staff).patch(
            url,
            {"name": "Reporting", "redirect_uris": ["https://reports.example.com/new", "https://reports.example.com/cb2"], "backchannel_logout_uri": ""},
            format="json",
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()["name"], "Reporting")
        self.assertEqual(response.json()["redirect_uris"], ["https://reports.example.com/new", "https://reports.example.com/cb2"])
        self.assertEqual(response.json()["backchannel_logout_uri"], "")
        self.assertFalse(ClientLogoutConfig.objects.filter(application_id=body["id"]).exists())
        entry = AuditLog.objects.get(action=AuditLog.Action.SERVICE_UPDATED)
        self.assertEqual(entry.changes["name"], {"from": "Reports", "to": "Reporting"})
        self.assertIn("redirect_uris", entry.changes)

    def test_edit_sets_back_channel_uri_and_keeps_the_name(self):
        app = self.app
        url = reverse("dashboard:service-detail", args=[app.pk])
        response = self.as_user(self.staff).patch(url, {"name": "billing", "backchannel_logout_uri": "https://billing.example.com/bc"}, format="json")
        self.assertEqual(response.status_code, 200, response.content)           # its own name is not a duplicate
        self.assertEqual(app.logout_config.backchannel_logout_uri, "https://billing.example.com/bc")

    def test_edit_validates(self):
        url = reverse("dashboard:service-detail", args=[self.app.pk])
        response = self.as_user(self.staff).patch(url, {"redirect_uris": ["ftp://x.example.com"]}, format="json")
        self.assertEqual(response.status_code, 400)
        self.app.refresh_from_db()
        self.assertEqual(self.app.redirect_uris, "https://billing.example.com/callback")

    def test_unchanged_edit_is_not_audited(self):
        url = reverse("dashboard:service-detail", args=[self.app.pk])
        self.as_user(self.staff).patch(url, {"name": "billing"}, format="json")
        self.assertFalse(AuditLog.objects.exists())

    def test_rotate_secret(self):
        body = self.register().json()
        response = self.as_user(self.staff).post(reverse("dashboard:service-rotate-secret", args=[body["id"]]))
        self.assertEqual(response.status_code, 200)
        new_secret = response.json()["client_secret"]
        self.assertNotEqual(new_secret, body["client_secret"])
        app = get_application_model().objects.get(pk=body["id"])
        self.assertTrue(check_password(new_secret, app.client_secret))
        self.assertFalse(check_password(body["client_secret"], app.client_secret))
        entry = AuditLog.objects.get(action=AuditLog.Action.SERVICE_SECRET_ROTATED)
        self.assertEqual(entry.target_label, "Reports")
        self.assertNotIn(new_secret, str(entry.changes))

    def test_unknown_service_is_404(self):
        client = self.as_user(self.staff)
        self.assertEqual(client.get(reverse("dashboard:service-detail", args=[9999])).status_code, 404)
        self.assertEqual(client.post(reverse("dashboard:service-rotate-secret", args=[9999])).status_code, 404)

    def test_audit_log_lists_service_actions(self):
        self.register()
        entry = self.as_user(self.staff).get(reverse("dashboard:audit-log")).json()["results"][0]
        self.assertEqual((entry["action"], entry["target_label"], entry["target_user"]), ("service.registered", "Reports", None))


class ServiceUserCountsTests(DashboardTestCase):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.crm = get_application_model().objects.create(
            name="crm",
            client_id="crm-client",  # fixed: a random id could match ?search=
            client_type="confidential",
            authorization_grant_type="authorization-code",
            redirect_uris="https://crm.example.com/callback",
            algorithm="RS256",
        )
        cls.unused = get_application_model().objects.create(
            name="unused",
            client_id="unused-client",  # fixed: a random id could match ?search=
            client_type="confidential",
            authorization_grant_type="authorization-code",
            redirect_uris="https://unused.example.com/callback",
            algorithm="RS256",
        )

    def sign_in(self, user, app, days_ago=0, revoked=False):
        token = get_refresh_token_model().objects.create(
            user=user, application=app, token=f"rt-{user.pk}-{app.pk}-{days_ago}-{revoked}"
        )
        get_refresh_token_model().objects.filter(pk=token.pk).update(
            created=timezone.now() - timedelta(days=days_ago),
            revoked=timezone.now() if revoked else None,
        )

    def counts(self, **params):
        response = self.as_user(self.staff).get(reverse("dashboard:service-user-counts"), params)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        return data, {row["name"]: row["users"] for row in data["results"]}

    def test_counts_different_users_per_service(self):
        self.sign_in(self.alice, self.app)
        self.sign_in(self.alice, self.app, days_ago=3)            # same person again: still 1
        self.sign_in(self.bob, self.app, days_ago=40, revoked=True)  # logged out since: still counted
        self.sign_in(self.alice, self.crm)

        data, counts = self.counts()

        self.assertEqual(counts, {"billing": 2, "crm": 1, "unused": 0})
        self.assertEqual([row["name"] for row in data["results"]], ["billing", "crm", "unused"])  # most first
        self.assertEqual(data["total_users"], 2)  # alice + bob, not 3

    def test_date_range(self):
        self.sign_in(self.alice, self.app, days_ago=1)
        self.sign_in(self.bob, self.app, days_ago=40)
        today = timezone.now().date()

        _, last_week = self.counts(**{"from": str(today - timedelta(days=7)), "to": str(today)})
        _, old = self.counts(to=str(today - timedelta(days=30)))

        self.assertEqual(last_week["billing"], 1)
        self.assertEqual(old["billing"], 1)

    def test_to_date_is_inclusive(self):
        self.sign_in(self.alice, self.app)
        today = str(timezone.now().date())
        _, counts = self.counts(**{"from": today, "to": today})
        self.assertEqual(counts["billing"], 1)

    def test_search(self):
        data, counts = self.counts(search="CR")
        self.assertEqual(list(counts), ["crm"])

    def test_bad_dates_are_400(self):
        client = self.as_user(self.staff)
        url = reverse("dashboard:service-user-counts")
        self.assertEqual(client.get(url, {"from": "yesterday"}).status_code, 400)
        response = client.get(url, {"from": "2026-12-02", "to": "2026-12-01"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("from", response.json()["errors"])

    def test_staff_only(self):
        url = reverse("dashboard:service-user-counts")
        self.assertEqual(self.client.get(url).status_code, 401)
        self.assertEqual(self.as_user(self.alice).get(url).status_code, 403)


class LoginMethodTests(DashboardTestCase):
    def log_login(self, email, path):
        from axes.models import AccessLog
        AccessLog.objects.create(username=email, ip_address="10.0.0.1", user_agent="x", http_accept="*", path_info=path)

    def test_method_column_and_filter(self):
        self.log_login("alice@example.com", "/api/auth/login/")
        self.log_login("bob@example.com", "/api/auth/google/callback/")
        self.log_login("root@example.com", "/admin/login/")
        client = self.as_user(self.staff)
        url = reverse("dashboard:login-activity")

        rows = {r["username"]: r["method"] for r in client.get(url).json()["results"]}
        self.assertEqual(rows, {"alice@example.com": "password", "bob@example.com": "google", "root@example.com": "password"})

        google = [r["username"] for r in client.get(url, {"method": "google"}).json()["results"]]
        password = sorted(r["username"] for r in client.get(url, {"method": "password"}).json()["results"])
        self.assertEqual(google, ["bob@example.com"])
        self.assertEqual(password, ["alice@example.com", "root@example.com"])
        self.assertEqual(client.get(url, {"method": "facebook"}).status_code, 400)

    def test_failed_logins_show_password_method(self):
        APIClient().post(reverse("accounts:login"), {"email": "alice@example.com", "password": "wrong"}, format="json")
        row = self.as_user(self.staff).get(reverse("dashboard:login-activity"), {"result": "failed"}).json()["results"][0]
        self.assertEqual(row["method"], "password")


class LoginServiceColumnTests(DashboardTestCase):
    def login(self, email=None, password=PASSWORD, **extra):
        return APIClient().post(
            reverse("accounts:login"), {"email": email or "alice@example.com", "password": password, **extra}, format="json"
        )

    def services(self, **params):
        rows = self.as_user(self.staff).get(reverse("dashboard:login-activity"), params).json()["results"]
        return [(row["username"], row["service"] and row["service"]["name"]) for row in rows]

    def test_login_for_an_app_shows_that_app(self):
        self.login(next=f"/o/authorize/?client_id={self.app.client_id}&response_type=code")
        row = self.as_user(self.staff).get(reverse("dashboard:login-activity")).json()["results"][0]
        self.assertEqual(row["service"], {"id": self.app.pk, "name": "billing", "client_id": self.app.client_id})

    def test_login_on_the_sso_site_shows_sso_portal(self):
        self.login()
        self.assertEqual(self.services(), [("alice@example.com", "SSO portal")])

    def test_unknown_client_id_counts_as_sso_portal(self):
        self.login(next="/o/authorize/?client_id=does-not-exist")
        self.assertEqual(self.services(), [("alice@example.com", "SSO portal")])

    def test_name_is_kept_after_the_app_is_deleted(self):
        self.login(next=f"/o/authorize/?client_id={self.app.client_id}")
        client_id = self.app.client_id
        self.app.delete()
        row = self.as_user(self.staff).get(reverse("dashboard:login-activity")).json()["results"][0]
        self.assertEqual(row["service"], {"id": None, "name": "billing", "client_id": client_id})

    def test_old_and_django_admin_logins(self):
        from axes.models import AccessLog
        for email, path in (("old@example.com", "/api/auth/login/"), ("root@example.com", "/admin/login/")):
            AccessLog.objects.create(username=email, ip_address="10.0.0.1", user_agent="x", http_accept="*", path_info=path)
        self.assertEqual(sorted(self.services()), [("old@example.com", None), ("root@example.com", "Django admin")])

    def test_each_login_gets_its_own_service(self):
        self.login(next=f"/o/authorize/?client_id={self.app.client_id}")
        self.login()
        self.assertEqual(self.services(), [("alice@example.com", "SSO portal"), ("alice@example.com", "billing")])

    def test_two_logins_in_the_same_session_each_keep_their_service(self):
        browser = APIClient()
        for next_url in (f"/o/authorize/?client_id={self.app.client_id}", None):
            data = {"email": "alice@example.com", "password": PASSWORD}
            if next_url:
                data["next"] = next_url
            self.assertEqual(browser.post(reverse("accounts:login"), data, format="json").status_code, 200)
        self.assertEqual(self.services(), [("alice@example.com", "SSO portal"), ("alice@example.com", "billing")])

    def test_user_detail_recent_logins_show_service(self):
        self.login(next=f"/o/authorize/?client_id={self.app.client_id}")
        data = self.as_user(self.staff).get(reverse("dashboard:user-detail", args=[self.alice.pk])).json()
        self.assertEqual(data["recent_logins"][0]["service"]["name"], "billing")
