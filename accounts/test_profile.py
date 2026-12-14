import base64
import io
import json
import tempfile
from pathlib import Path

from django.contrib.auth.hashers import make_password
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from PIL import Image
from rest_framework.test import APIClient

from accounts.models import ExternalIdentity, User
from accounts.test_oidc import OIDCTestCase

PASSWORD = "correct-horse-battery-staple"


def image_bytes(fmt="PNG", size=(800, 600), mode="RGB"):
    out = io.BytesIO()
    Image.new(mode, size, "red").save(out, fmt)
    return out.getvalue()


class ProfileAPITests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("alice@example.com", PASSWORD, email_verified=True)
        self.client = APIClient()
        self.client.force_login(self.user)

    def test_me_includes_profile_fields(self):
        data = self.client.get(reverse("accounts:me")).json()
        for field in ("phone_number", "address", "picture"):
            self.assertIn(field, data)
        self.assertEqual(data["picture"], "")

    def test_patch_updates_profile(self):
        response = self.client.patch(
            reverse("accounts:me"),
            {"first_name": "Alice", "phone_number": "+8801712345678", "address": "Dhaka"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual((self.user.first_name, self.user.phone_number, self.user.address), ("Alice", "+8801712345678", "Dhaka"))

    def test_patch_rejects_bad_phone(self):
        response = self.client.patch(reverse("accounts:me"), {"phone_number": "call me"}, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("phone_number", response.json()["errors"])

    def test_patch_cannot_change_email_or_admin_flags(self):
        self.client.patch(reverse("accounts:me"), {"email": "evil@example.com", "is_staff": True}, format="json")
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "alice@example.com")
        self.assertFalse(self.user.is_staff)

    def test_patch_requires_csrf_token(self):
        client = APIClient(enforce_csrf_checks=True)
        client.force_login(self.user)
        response = client.patch(reverse("accounts:me"), {"first_name": "X"}, format="json")
        self.assertEqual(response.status_code, 403)

    def test_anonymous_cannot_edit(self):
        response = APIClient().patch(reverse("accounts:me"), {"first_name": "X"}, format="json")
        self.assertEqual(response.status_code, 401)

    def upload(self, data, name="me.png"):
        upload = io.BytesIO(data)
        upload.name = name
        return self.client.put(reverse("accounts:me-picture"), {"picture": upload}, format="multipart")

    def test_picture_upload_is_resized_reencoded_and_served(self):
        response = self.upload(image_bytes(size=(2000, 1000)))
        self.assertEqual(response.status_code, 200)
        url = response.json()["picture"]
        self.assertTrue(url.endswith("/"))
        self.user.refresh_from_db()
        self.assertEqual(self.user.picture_content_type, "image/webp")

        served = APIClient().get(reverse("accounts:picture", args=[self.user.picture_key]))
        self.assertEqual(served.status_code, 200)
        self.assertEqual(served["Content-Type"], "image/webp")
        self.assertIn("immutable", served["Cache-Control"])
        with Image.open(io.BytesIO(served.content)) as image:
            self.assertEqual(max(image.size), 512)

    def test_new_upload_changes_url(self):
        first = self.upload(image_bytes()).json()["picture"]
        second = self.upload(image_bytes("JPEG")).json()["picture"]
        self.assertNotEqual(first, second)
        old_key = first.rstrip("/").rsplit("/", 1)[-1]
        self.assertEqual(APIClient().get(reverse("accounts:picture", args=[old_key])).status_code, 404)

    def test_non_image_is_rejected(self):
        response = self.upload(b"<script>alert(1)</script>", name="x.png")
        self.assertEqual(response.status_code, 400)
        self.user.refresh_from_db()
        self.assertEqual(self.user.picture_key, "")

    def test_delete_picture(self):
        self.upload(image_bytes())
        response = self.client.delete(reverse("accounts:me-picture"))
        self.assertEqual(response.json()["picture"], "")
        self.user.refresh_from_db()
        self.assertIsNone(self.user.picture)

    def test_unknown_picture_is_404(self):
        self.assertEqual(APIClient().get(reverse("accounts:picture", args=["nope"])).status_code, 404)


class ProfileClaimTests(OIDCTestCase):
    def setUp(self):
        self.user.phone_number = "+8801712345678"
        self.user.address = "House 1, Dhaka"
        self.user.picture_key = "abc"
        self.user.picture = b"x"
        self.user.save()

    def claims(self, scope):
        code, verifier = self.get_code(scope=scope)
        return self.verify_id_token(self.exchange(code, verifier).json()["id_token"])

    def test_claims_follow_scopes(self):
        claims = self.claims("openid profile email phone address")
        self.assertTrue(claims["picture"].endswith("/api/auth/pictures/abc/"))
        self.assertEqual(claims["phone_number"], "+8801712345678")
        self.assertEqual(claims["address"], {"formatted": "House 1, Dhaka"})

    def test_phone_and_address_need_their_scopes(self):
        claims = self.claims("openid profile email")
        self.assertIn("picture", claims)
        self.assertNotIn("phone_number", claims)
        self.assertNotIn("address", claims)

    def test_empty_values_are_not_sent(self):
        User.objects.filter(pk=self.user.pk).update(phone_number="", address="", picture=None, picture_key="")
        claims = self.claims("openid profile email phone address")
        for claim in ("picture", "phone_number", "address"):
            self.assertNotIn(claim, claims)


class ImportUsersTests(TestCase):
    def run_import(self, entries, dry_run=False):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp, "in.json"), Path(tmp, "map.json")
            source.write_text(json.dumps(entries))
            args = [str(source), "--map-out", str(target)] + (["--dry-run"] if dry_run else [])
            call_command("import_users", *args, stdout=io.StringIO())
            return json.loads(target.read_text())

    def entry(self, **overrides):
        data = {
            "kagoj_id": "11111111-1111-1111-1111-111111111111",
            "email": "Bob@Example.com",
            "full_name": "Bob Rahman Khan",
            "password_hash": make_password("old-kagoj-password"),
            "is_active": True,
            "phone_number": "+8801712345678",
            "address": "Dhaka",
            "picture_base64": base64.b64encode(image_bytes()).decode(),
            "google_sub": "google-123",
        }
        data.update(overrides)
        return data

    def test_new_user_keeps_password_and_profile(self):
        result = self.run_import([self.entry()])
        user = User.objects.get(email="bob@example.com")
        self.assertEqual(result["links"], {"11111111-1111-1111-1111-111111111111": "11111111-1111-1111-1111-111111111111"})
        self.assertTrue(user.check_password("old-kagoj-password"))
        self.assertTrue(user.email_verified)
        self.assertEqual((user.first_name, user.last_name), ("Bob", "Rahman Khan"))
        self.assertEqual((user.phone_number, user.address), ("+8801712345678", "Dhaka"))
        self.assertEqual(user.picture_content_type, "image/webp")
        self.assertTrue(user.external_identities.filter(provider="google", subject="google-123").exists())

    def test_new_user_gets_the_same_id_as_in_kagoj(self):
        self.run_import([self.entry()])
        self.assertEqual(str(User.objects.get(email="bob@example.com").pk), "11111111-1111-1111-1111-111111111111")

    def test_id_that_is_not_a_uuid_or_is_taken_gets_a_new_id(self):
        taken = User.objects.create_user("taken@example.com", PASSWORD)
        result = self.run_import([
            self.entry(kagoj_id="2", email="c@example.com"),
            self.entry(kagoj_id=str(taken.pk), email="d@example.com"),
        ])
        self.assertEqual(result["report"]["counts"]["created_with_new_id"], 2)
        self.assertNotEqual(User.objects.get(email="d@example.com").pk, taken.pk)

    def test_inactive_user_is_imported_inactive(self):
        self.run_import([self.entry(is_active=False)])
        self.assertFalse(User.objects.get(email="bob@example.com").is_active)

    def test_missing_or_unknown_hash_gives_unusable_password(self):
        self.run_import([self.entry(password_hash="!unusable"), self.entry(kagoj_id="2", email="c@example.com", password_hash="md5$x$y")])
        for email in ("bob@example.com", "c@example.com"):
            self.assertFalse(User.objects.get(email=email).has_usable_password())

    def test_existing_verified_user_is_linked_without_overwriting(self):
        existing = User.objects.create_user("bob@example.com", PASSWORD, first_name="Robert", email_verified=True, address="Old")
        result = self.run_import([self.entry()])
        existing.refresh_from_db()
        self.assertEqual(result["links"]["11111111-1111-1111-1111-111111111111"], str(existing.pk))
        self.assertTrue(existing.check_password(PASSWORD))
        self.assertEqual(existing.first_name, "Robert")
        self.assertEqual(existing.address, "Old")                    # not overwritten
        self.assertEqual(existing.phone_number, "+8801712345678")    # filled in

    def test_existing_unverified_user_is_not_linked(self):
        User.objects.create_user("bob@example.com", "squatter-password-123", email_verified=False)
        result = self.run_import([self.entry()])
        self.assertEqual(result["links"], {})
        self.assertIn("unverified", result["report"]["problems"][0]["problem"])

    def test_google_owned_by_someone_else_is_reported(self):
        other = User.objects.create_user("other@example.com", PASSWORD, email_verified=True)
        ExternalIdentity.objects.create(user=other, provider="google", subject="google-123", email=other.email)
        result = self.run_import([self.entry()])
        self.assertIn("11111111-1111-1111-1111-111111111111", result["links"])
        self.assertIn("Google", result["report"]["problems"][0]["problem"])

    def test_bad_entry_is_skipped_others_imported(self):
        result = self.run_import([self.entry(email="not-an-email"), self.entry(kagoj_id="2", email="ok@example.com")])
        self.assertEqual(list(result["links"]), ["2"])
        self.assertEqual(result["report"]["counts"]["problems"], 1)

    def test_bad_picture_does_not_block_user(self):
        result = self.run_import([self.entry(picture_base64=base64.b64encode(b"not an image").decode())])
        self.assertEqual(len(result["links"]), 1)
        self.assertEqual(User.objects.get(email="bob@example.com").picture_key, "")

    def test_dry_run_writes_nothing(self):
        result = self.run_import([self.entry()], dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertEqual(len(result["links"]), 1)
        self.assertFalse(User.objects.filter(email="bob@example.com").exists())

    def test_rerun_is_idempotent(self):
        first = self.run_import([self.entry()])
        second = self.run_import([self.entry()])
        self.assertEqual(first["links"], second["links"])
        self.assertEqual(User.objects.filter(email="bob@example.com").count(), 1)


class ReturnTargetTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        from oauth2_provider.models import get_application_model
        Application = get_application_model()
        Application.objects.create(
            name="Kagoj", client_id="kagoj", client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            redirect_uris="https://kagoj.example.com/api/sso/callback",
            post_logout_redirect_uris="http://localhost:3002/", algorithm=Application.RS256_ALGORITHM,
        )
        cls.user = User.objects.create_user("bob@example.com", PASSWORD, email_verified=True)

    def check(self, url):
        client = APIClient()
        client.force_authenticate(self.user)
        return client.get(reverse("accounts:return-target"), {"url": url})

    def test_pages_of_registered_services_are_accepted(self):
        for url in ("https://kagoj.example.com/profile?tab=1", "http://localhost:3002/dashboard"):
            with self.subTest(url):
                response = self.check(url)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), {"url": url, "service_name": "Kagoj"})

    def test_other_urls_are_refused(self):
        for url in ("https://evil.example.com/", "http://kagoj.example.com/",  # wrong scheme
                    "https://kagoj.example.com.evil.com/", "https://x@kagoj.example.com/",
                    "javascript:alert(1)", "//kagoj.example.com/", "/profile", ""):
            with self.subTest(url):
                self.assertEqual(self.check(url).status_code, 400)

    def test_requires_sign_in(self):
        self.assertEqual(APIClient().get(reverse("accounts:return-target"), {"url": "http://localhost:3002/"}).status_code, 401)
