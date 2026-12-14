from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient

from accounts.models import User

PASSWORD = "correct-horse-battery-staple"


class AuthAPITestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user("alice@example.com", PASSWORD, email_verified=True)


    def setUp(self):
        self.client = APIClient()

    def login(self, email, password, **extra):
        return self.client.post(
            reverse("accounts:login"),
            {"email": email, "password": password, **extra},
            format="json",
        )


class LoginTests(AuthAPITestCase):
    def test_login_succeeds_case_insensitively(self):
        response = self.login("ALICE@Example.com", PASSWORD)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["user"]["email"], "alice@example.com")
        self.assertIn("_auth_user_id", self.client.session)

    def test_login_records_password_method(self):
        self.login("alice@example.com", PASSWORD)
        self.assertEqual(User.objects.get(email="alice@example.com").last_login_method, "password")

    def test_failed_login_does_not_change_method(self):
        self.login("alice@example.com", "wrong-password")
        self.assertEqual(User.objects.get(email="alice@example.com").last_login_method, "")

    def test_response_never_exposes_sensitive_fields(self):
        user = self.login("alice@example.com", PASSWORD).json()["user"]
        for field in ("password", "is_staff", "is_superuser"):
            self.assertNotIn(field, user)

    def test_wrong_password_returns_generic_error(self):
        response = self.login("alice@example.com", "wrong-password")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"]["__all__"][0]["code"], "invalid_login")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_unknown_email_returns_same_error_as_wrong_password(self):
        response = self.login("nobody@example.com", "whatever-password")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"]["__all__"][0]["code"], "invalid_login")

    def test_invalid_email_error_uses_email_key(self):
        response = self.login("not-an-email", PASSWORD)
        self.assertEqual(response.status_code, 400)
        self.assertIn("email", response.json()["errors"])

    def test_safe_next_is_returned(self):
        target = "/o/authorize/?client_id=abc"
        response = self.login("alice@example.com", PASSWORD, next=target)
        self.assertEqual(response.json()["redirect_to"], target)

    def test_external_next_is_replaced(self):
        for evil in ("https://evil.example.com/", "//evil.example.com/", "javascript:alert(1)"):
            with self.subTest(next=evil):
                self.client.logout()
                response = self.login("alice@example.com", PASSWORD, next=evil)
                self.assertEqual(response.json()["redirect_to"], "/")


class CsrfTests(AuthAPITestCase):
    def setUp(self):
        self.client = APIClient(enforce_csrf_checks=True)

    def test_login_without_csrf_token_is_rejected(self):
        response = self.login("alice@example.com", PASSWORD)
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_login_with_csrf_token_succeeds(self):
        self.client.get(reverse("accounts:csrf"))
        token = self.client.cookies["csrftoken"].value
        response = self.client.post(
            reverse("accounts:login"),
            {"email": "alice@example.com", "password": PASSWORD},
            format="json",
            HTTP_X_CSRFTOKEN=token,
        )
        self.assertEqual(response.status_code, 200)

    def test_logout_without_csrf_token_is_rejected(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("accounts:logout"))
        self.assertEqual(response.status_code, 403)
        self.assertIn("_auth_user_id", self.client.session)


class LockoutTests(AuthAPITestCase):
    def test_account_locks_after_repeated_failures(self):
        for _ in range(5):
            self.login("alice@example.com", "wrong-password")
        response = self.login("alice@example.com", PASSWORD)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.json()["code"], "locked_out")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_case_variants_share_one_lockout_counter(self):
        for email in ("alice@example.com", "ALICE@example.com", "Alice@Example.com",
                      "aLiCe@EXAMPLE.com", "ALICE@EXAMPLE.COM"):
            self.login(email, "wrong-password")
        response = self.login("alice@example.com", PASSWORD)
        self.assertEqual(response.status_code, 429)


class SessionEndpointTests(AuthAPITestCase):
    def test_me_requires_login(self):
        response = self.client.get(reverse("accounts:me"))
        self.assertEqual(response.status_code, 401)

    def test_me_returns_current_user(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("accounts:me"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["id"], str(self.user.id))

    def test_logout_rejects_get(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("accounts:logout"))
        self.assertEqual(response.status_code, 405)
        self.assertIn("_auth_user_id", self.client.session)

    def test_logout_ends_session(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("accounts:logout"))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(self.client.get(reverse("accounts:me")).status_code, 401)


class SingleAdminRoleTests(TestCase):
    """is_staff and is_superuser are one role: they always stay equal."""

    def test_creating_staff_makes_superuser(self):
        user = User.objects.create_user("a@example.com", PASSWORD, is_staff=True)
        self.assertTrue(user.is_superuser)

    def test_creating_superuser_flag_makes_staff(self):
        user = User.objects.create_user("b@example.com", PASSWORD, is_superuser=True)
        self.assertTrue(user.is_staff)

    def test_promoting_with_either_flag(self):
        for flag in ("is_staff", "is_superuser"):
            user = User.objects.create_user(f"{flag}@example.com", PASSWORD)
            user = User.objects.get(pk=user.pk)
            setattr(user, flag, True)
            user.save()
            user.refresh_from_db()
            self.assertTrue(user.is_staff and user.is_superuser)

    def test_demoting_with_either_flag(self):
        for flag in ("is_staff", "is_superuser"):
            user = User.objects.create_superuser(f"{flag}@example.com", PASSWORD)
            user = User.objects.get(pk=user.pk)
            setattr(user, flag, False)
            user.save()
            user.refresh_from_db()
            self.assertFalse(user.is_staff or user.is_superuser)

    def test_update_fields_saves_both_flags(self):
        user = User.objects.get(pk=User.objects.create_user("c@example.com", PASSWORD).pk)
        user.is_staff = True
        user.save(update_fields=["is_staff"])
        user.refresh_from_db()
        self.assertTrue(user.is_superuser)

    def test_database_rejects_mismatched_flags(self):
        from django.db import IntegrityError, transaction

        user = User.objects.create_user("d@example.com", PASSWORD)
        with self.assertRaises(IntegrityError), transaction.atomic():
            User.objects.filter(pk=user.pk).update(is_staff=True)  # bypasses save()


class AdminEmailReadOnlyTests(TestCase):
    def test_django_admin_cannot_change_an_email(self):
        admin_user = User.objects.create_user("root@example.com", "pw-123456789", is_staff=True)
        target = User.objects.create_user("bob@example.com", "pw-123456789")
        self.client.force_login(admin_user)
        url = reverse("admin:accounts_user_change", args=[target.pk])
        page = self.client.get(url)
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, 'name="email"')
        self.client.post(url, {"email": "evil@example.com", "first_name": "Bob", "is_active": "on",
                               "date_joined_0": "2026-01-01", "date_joined_1": "00:00:00"})
        target.refresh_from_db()
        self.assertEqual(target.email, "bob@example.com")
