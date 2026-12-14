import json
from io import StringIO
from unittest import mock

import requests
from django.core.management import CommandError, call_command
from django.test import TestCase
from django.urls import reverse
from jwcrypto import jwk, jwt
from oauth2_provider.models import get_application_model
from rest_framework.test import APIClient

from accounts.models import User
from clients.models import ClientUserUpdateConfig, UserUpdateDelivery
from clients.user_updates import (
    USER_UPDATE_TOKEN_TYPE,
    USER_UPDATED_EVENT,
    deliver_pending_user_updates,
)

Application = get_application_model()
KAGOJ_URI = "https://kagoj.example.com/api/users/sso-user-updated/"


def http_response(status_code):
    return mock.Mock(status_code=status_code)


def make_app(client_id):
    return Application.objects.create(
        name=client_id.title(), client_id=client_id, client_type=Application.CLIENT_CONFIDENTIAL,
        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        redirect_uris=f"https://{client_id}.example.com/cb/", algorithm=Application.RS256_ALGORITHM,
    )


class UserUpdateTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.kagoj = make_app("kagoj")
        cls.other = make_app("other")  # no user-update URI: never notified
        ClientUserUpdateConfig.objects.create(application=cls.kagoj, user_update_uri=KAGOJ_URI)
        cls.user = User.objects.create_user("alice@example.com", "pw-123456789", first_name="Alice",
                                            last_name="Smith", email_verified=True)

    def change(self, **fields):
        with self.captureOnCommitCallbacks(execute=True):
            for name, value in fields.items():
                setattr(self.user, name, value)
            self.user.save()

    def queued(self):
        return list(UserUpdateDelivery.objects.values_list("application__client_id", "subject", "status"))


@mock.patch("clients.user_updates.requests.post", return_value=http_response(503))  # service down: stays queued
class QueueTests(UserUpdateTestCase):
    def test_name_change_queues_one_delivery_per_configured_app(self, post):
        self.change(first_name="Alicia")
        self.assertEqual(self.queued(), [("kagoj", str(self.user.pk), "pending")])

    def test_other_changes_queue_nothing(self, post):
        self.change(phone_number="+8801712345678", address="Dhaka")
        with self.captureOnCommitCallbacks(execute=True):
            self.user.last_login_method = "password"
            self.user.save(update_fields=["last_login_method"])
        self.assertEqual(self.queued(), [])

    def test_new_user_queues_nothing(self, post):
        with self.captureOnCommitCallbacks(execute=True):
            User.objects.create_user("bob@example.com", "pw-123456789", first_name="Bob")
        self.assertEqual(self.queued(), [])

    def test_repeated_changes_share_one_pending_delivery(self, post):
        self.change(first_name="A1")
        self.change(first_name="A2")
        self.assertEqual(len(self.queued()), 1)

    def test_profile_page_edit_queues_update(self, post):
        client = APIClient()
        client.force_authenticate(self.user)
        with self.captureOnCommitCallbacks(execute=True):
            response = client.patch(reverse("accounts:me"), {"first_name": "Alicia"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.queued()), 1)


class DeliveryTests(UserUpdateTestCase):
    def decode(self, token):
        jwks = self.client.get(reverse("oauth2_provider:jwks-info")).content.decode()
        parsed = jwt.JWT(jwt=token, key=jwk.JWKSet.from_json(jwks), algs=["RS256"])
        return parsed.token.jose_header, json.loads(parsed.claims)

    @mock.patch("clients.user_updates.requests.post", return_value=http_response(200))
    def test_sent_right_away_with_a_signed_token(self, post):
        self.change(first_name="Alicia", last_name="Rahman")
        post.assert_called_once()  # during the save, not later by the worker
        self.assertEqual(post.call_args.args[0], KAGOJ_URI)
        header, claims = self.decode(post.call_args.kwargs["data"]["user_update_token"])
        self.assertEqual(header["typ"], USER_UPDATE_TOKEN_TYPE)
        self.assertEqual(claims["aud"], "kagoj")
        self.assertEqual(claims["sub"], str(self.user.pk))
        self.assertIn(USER_UPDATED_EVENT, claims["events"])
        self.assertEqual((claims["name"], claims["email"]), ("Alicia Rahman", "alice@example.com"))
        self.assertEqual(UserUpdateDelivery.objects.get().status, "delivered")

    def test_failure_is_retried_later_with_current_values(self):
        with mock.patch("clients.user_updates.requests.post", return_value=http_response(500)):
            self.change(first_name="Alicia")
        delivery = UserUpdateDelivery.objects.get()
        self.assertEqual((delivery.status, delivery.attempts, delivery.last_error), ("pending", 1, "HTTP 500"))
        self.assertEqual(deliver_pending_user_updates(), 0)  # not due yet

        UserUpdateDelivery.objects.update(next_attempt_at=delivery.created_at)
        User.objects.filter(pk=self.user.pk).update(last_name="Rahman")  # changed meanwhile
        with mock.patch("clients.user_updates.requests.post", return_value=http_response(200)) as post:
            self.assertEqual(deliver_pending_user_updates(), 1)
        _, claims = self.decode(post.call_args.kwargs["data"]["user_update_token"])
        self.assertEqual(claims["name"], "Alicia Rahman")

    @mock.patch("clients.user_updates.requests.post", side_effect=requests.ConnectionError("refused"))
    def test_gives_up_after_max_attempts(self, post):
        with self.settings(BACKCHANNEL_LOGOUT_MAX_ATTEMPTS=1):
            self.change(first_name="Alicia")
        self.assertEqual(UserUpdateDelivery.objects.get().status, "failed")

    @mock.patch("clients.user_updates.requests.post")
    def test_deleted_user_is_not_sent(self, post):
        UserUpdateDelivery.objects.create(application=self.kagoj, subject="7c9e6679-7425-40de-944b-e07fc1f90ae7")
        deliver_pending_user_updates()
        post.assert_not_called()
        delivery = UserUpdateDelivery.objects.get()
        self.assertEqual((delivery.status, delivery.last_error), ("failed", "User no longer exists."))


class SetUserUpdateUriCommandTests(UserUpdateTestCase):
    def test_sets_and_replaces_uri(self):
        call_command("set_user_update_uri", "other", "https://other.example.com/updated/", stdout=StringIO())
        self.assertEqual(self.other.user_update_config.user_update_uri, "https://other.example.com/updated/")
        call_command("set_user_update_uri", "other", "https://other.example.com/v2/", stdout=StringIO())
        self.assertEqual(ClientUserUpdateConfig.objects.get(application=self.other).user_update_uri,
                         "https://other.example.com/v2/")

    def test_rejects_unknown_client_and_bad_uri(self):
        with self.assertRaises(CommandError):
            call_command("set_user_update_uri", "nope", "https://x.example.com/", stdout=StringIO())
        with self.assertRaises(Exception):
            call_command("set_user_update_uri", "other", "not a url", stdout=StringIO())
