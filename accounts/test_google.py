"""
"Continue with Google", tested against a fake Google: a test RSA key signs real ID tokens,
so Authlib's real checks (state, PKCE, signature, issuer, audience, expiry, nonce) all run.
"""
import time
from unittest import mock
from urllib.parse import parse_qs, urlparse

from authlib.integrations.django_client.apps import DjangoOAuth2App
from authlib.jose import JsonWebKey, jwt
from django.test import TestCase, override_settings
from django.urls import reverse
from oauth2_provider.models import get_application_model, get_refresh_token_model
from rest_framework.test import APIClient

from accounts.google import _google_client
from accounts.models import ExternalIdentity, User

PASSWORD = "correct-horse-battery-staple"
CLIENT_ID = "test-client.apps.googleusercontent.com"
ISSUER = "https://accounts.google.com"
METADATA = {
    "issuer": ISSUER,
    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
    "token_endpoint": "https://oauth2.googleapis.com/token",
    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
}
GOOGLE_KEY = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "test-key"})
OTHER_KEY = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "test-key"})


@override_settings(GOOGLE_CLIENT_ID=CLIENT_ID, GOOGLE_CLIENT_SECRET="test-secret")
class GoogleLoginTests(TestCase):
    def setUp(self):
        _google_client.cache_clear()
        self.client = APIClient()
        patches = [
            mock.patch.object(DjangoOAuth2App, "load_server_metadata", return_value=METADATA),
            mock.patch.object(DjangoOAuth2App, "fetch_jwk_set", return_value={"keys": [GOOGLE_KEY.as_dict(is_private=False)]}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    # --- helpers -------------------------------------------------------------

    def start(self, next_url="/o/authorize/?client_id=billing"):
        response = self.client.get(reverse("accounts:google-login"), {"next": next_url})
        self.assertEqual(response.status_code, 302)
        return {key: values[0] for key, values in parse_qs(urlparse(response["Location"]).query).items()}

    def id_token(self, nonce, key=GOOGLE_KEY, **overrides):
        now = int(time.time())
        claims = {
            "iss": ISSUER, "aud": CLIENT_ID, "iat": now, "exp": now + 300, "nonce": nonce,
            "sub": "google-123", "email": "alice@gmail.com", "email_verified": True,
            "given_name": "Alice", "family_name": "Smith",
        }
        claims.update(overrides)
        return jwt.encode({"alg": "RS256", "kid": "test-key"}, claims, key).decode()

    def sign_in(self, next_url="/o/authorize/?client_id=billing", key=GOOGLE_KEY, state=None, nonce=None, **claims):
        """Run the whole flow. Returns (callback response, params sent to Google's token endpoint)."""
        auth = self.start(next_url)
        token = self.id_token(nonce or auth["nonce"], key=key, **claims)
        with mock.patch.object(
            DjangoOAuth2App, "fetch_access_token",
            return_value={"access_token": "google-access", "token_type": "Bearer", "id_token": token},
        ) as fetch:
            response = self.client.get(
                reverse("accounts:google-callback"), {"code": "google-code", "state": state or auth["state"]}
            )
        return response, (fetch.call_args.kwargs if fetch.called else None)

    def assertLoginError(self, response, code):
        self.assertEqual(response.status_code, 302)
        location = urlparse(response["Location"])
        self.assertEqual(location.path, "/login/")
        self.assertEqual(parse_qs(location.query)["error"], [code])
        self.assertNotIn("_auth_user_id", self.client.session)

    def assertSignedInAs(self, user):
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        self.assertEqual(self.client.get(reverse("accounts:me")).json()["email"], user.email)

    # --- start ---------------------------------------------------------------

    def test_start_sends_user_to_google_with_state_nonce_and_pkce(self):
        auth = self.start()
        self.assertEqual(auth["client_id"], CLIENT_ID)
        self.assertEqual(auth["redirect_uri"], "http://localhost:3001/api/auth/google/callback/")
        self.assertEqual(auth["scope"], "openid email profile")
        self.assertEqual(auth["code_challenge_method"], "S256")
        self.assertEqual(auth["prompt"], "select_account")
        for param in ("state", "nonce", "code_challenge"):
            self.assertGreaterEqual(len(auth[param]), 20)

    @override_settings(GOOGLE_CLIENT_ID="", GOOGLE_CLIENT_SECRET="")
    def test_disabled_when_not_configured(self):
        self.assertEqual(self.client.get(reverse("accounts:google-login")).status_code, 404)
        self.assertEqual(self.client.get(reverse("accounts:google-callback")).status_code, 404)

    # --- who gets signed in --------------------------------------------------

    def test_new_user_is_created_and_signed_in(self):
        response, token_request = self.sign_in()

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], "/o/authorize/?client_id=billing")
        user = User.objects.get(email="alice@gmail.com")
        self.assertTrue(user.email_verified)
        self.assertFalse(user.has_usable_password())
        self.assertEqual((user.first_name, user.last_name), ("Alice", "Smith"))
        self.assertEqual(user.external_identities.get().subject, "google-123")
        self.assertTrue(token_request["code_verifier"])  # PKCE verifier sent to Google
        self.assertSignedInAs(user)
        self.assertEqual(user.last_login_method, "google")

    def test_existing_verified_account_is_linked_and_keeps_its_password(self):
        user = User.objects.create_user("Alice@Gmail.com", PASSWORD, email_verified=True)
        response, _ = self.sign_in()
        self.assertEqual(response.status_code, 302)
        user.refresh_from_db()
        self.assertTrue(user.check_password(PASSWORD))
        self.assertEqual(User.objects.count(), 1)
        self.assertSignedInAs(user)

    def test_linking_unverified_account_removes_its_password_and_sessions(self):
        # Someone registered this email (no verification) and has a session and app tokens.
        squatter = APIClient()
        user = User.objects.create_user("alice@gmail.com", PASSWORD)
        squatter.force_login(user)
        app = get_application_model().objects.create(
            name="billing", client_type="confidential", authorization_grant_type="authorization-code",
            redirect_uris="https://billing.example.com/cb", algorithm="RS256",
        )
        token = get_refresh_token_model().objects.create(user=user, application=app, token="rt")

        self.sign_in()

        user.refresh_from_db()
        self.assertFalse(user.has_usable_password())
        self.assertTrue(user.email_verified)
        token.refresh_from_db()
        self.assertIsNotNone(token.revoked)
        self.assertEqual(squatter.get(reverse("accounts:me")).status_code, 401)
        self.assertSignedInAs(user)

    def test_returning_user_is_found_by_google_id_even_if_email_changed(self):
        user = User.objects.create_user("alice@gmail.com", None, email_verified=True)
        ExternalIdentity.objects.create(user=user, provider="google", subject="google-123", email="alice@gmail.com")
        self.sign_in(email="alice.new@gmail.com")
        self.assertSignedInAs(user)
        self.assertEqual(user.external_identities.get().email, "alice.new@gmail.com")
        self.assertEqual(User.objects.count(), 1)

    def test_email_linked_to_another_google_account_is_refused(self):
        user = User.objects.create_user("alice@gmail.com", PASSWORD, email_verified=True)
        ExternalIdentity.objects.create(user=user, provider="google", subject="google-OTHER", email="alice@gmail.com")
        response, _ = self.sign_in()
        self.assertLoginError(response, "google_account_mismatch")

    def test_unverified_google_email_is_refused(self):
        User.objects.create_user("alice@gmail.com", PASSWORD, email_verified=True)
        response, _ = self.sign_in(email_verified=False)
        self.assertLoginError(response, "google_email_unverified")
        self.assertFalse(ExternalIdentity.objects.exists())

    def test_deactivated_user_is_refused(self):
        User.objects.create_user("alice@gmail.com", PASSWORD, email_verified=True, is_active=False)
        response, _ = self.sign_in()
        self.assertLoginError(response, "account_disabled")

    # --- protocol checks -----------------------------------------------------

    def test_wrong_state_is_refused(self):
        response, token_request = self.sign_in(state="attacker-state")
        self.assertLoginError(response, "google_failed")
        self.assertIsNone(token_request)  # never even exchanged the code

    def test_callback_without_start_is_refused(self):
        response = self.client.get(reverse("accounts:google-callback"), {"code": "x", "state": "y"})
        self.assertLoginError(response, "google_failed")

    def test_token_signed_by_another_key_is_refused(self):
        response, _ = self.sign_in(key=OTHER_KEY)
        self.assertLoginError(response, "google_failed")
        self.assertFalse(User.objects.exists())

    def test_wrong_nonce_is_refused(self):
        response, _ = self.sign_in(nonce="not-the-nonce-we-sent")
        self.assertLoginError(response, "google_failed")

    def test_token_for_another_app_is_refused(self):
        response, _ = self.sign_in(aud="someone-elses-client-id")
        self.assertLoginError(response, "google_failed")

    def test_expired_token_is_refused(self):
        response, _ = self.sign_in(exp=int(time.time()) - 3600, iat=int(time.time()) - 7200)
        self.assertLoginError(response, "google_failed")

    def test_cancel_at_google(self):
        self.start()
        response = self.client.get(reverse("accounts:google-callback"), {"error": "access_denied"})
        self.assertLoginError(response, "google_cancelled")
        self.assertEqual(parse_qs(urlparse(response["Location"]).query)["next"], ["/o/authorize/?client_id=billing"])

    def test_google_sign_in_is_recorded_as_google(self):
        from axes.models import AccessLog
        self.sign_in()
        self.assertEqual(AccessLog.objects.get(username="alice@gmail.com").path_info, "/api/auth/google/callback/")

    def test_google_login_records_the_service(self):
        from accounts.models import LoginService
        app = get_application_model().objects.create(
            name="Billing", client_id="billing-id", client_type="confidential",
            authorization_grant_type="authorization-code", redirect_uris="https://billing.example.com/cb", algorithm="RS256",
        )
        self.sign_in(next_url="/o/authorize/?client_id=billing-id&response_type=code")
        self.assertEqual(LoginService.objects.get().application, app)

    def test_unsafe_next_is_replaced(self):
        response, _ = self.sign_in(next_url="https://evil.example.com/")
        self.assertEqual(response["Location"], "/")
