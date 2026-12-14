import base64
import uuid

from django.test import TestCase
from django.urls import reverse
from oauth2_provider.models import get_application_model
from rest_framework.test import APIClient

from accounts.models import User

from .activity import MAX_EVENTS_PER_BATCH
from .models import UserActivity

Application = get_application_model()
SECRET = "kagoj-secret"
URL = "/api/clients/activity/"


def basic(client_id, secret):
    return "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()


class ActivityTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.alice = User.objects.create_user("alice@example.com", "pw-long-enough-123", first_name="Alice")
        cls.kagoj = Application.objects.create(
            name="Kagoj", client_id="kagoj", client_secret=SECRET,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            redirect_uris="https://kagoj.example.com/callback", algorithm="RS256",
        )
        cls.jiggasha = Application.objects.create(
            name="Jiggasha", client_id="jiggasha", client_secret="jiggasha-secret",
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            redirect_uris="https://jiggasha.example.com/callback", algorithm="RS256",
        )

    def setUp(self):
        self.client = APIClient()

    def event(self, **overrides):
        return {
            "id": str(uuid.uuid4()), "sub": str(self.alice.pk), "ip": "203.0.113.7",
            "method": "GET", "path": "/api/users/profile/", "status": 200,
            "time": "2026-12-14T05:00:00Z", **overrides,
        }

    def send(self, events, auth=None):
        return self.client.post(
            URL, {"events": events}, format="json",
            HTTP_AUTHORIZATION=auth if auth is not None else basic("kagoj", SECRET),
        )


class IngestAuthTests(ActivityTestCase):
    def test_needs_client_credentials(self):
        for label, auth in {
            "none": "",
            "wrong secret": basic("kagoj", "nope"),
            "unknown client": basic("nobody", SECRET),
            "not base64": "Basic !!!",
            "bearer token": "Bearer abc",
        }.items():
            with self.subTest(label):
                response = self.send([self.event()], auth=auth)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response["WWW-Authenticate"], 'Basic realm="sso"')
        self.assertFalse(UserActivity.objects.exists())

    def test_public_clients_cannot_report(self):
        Application.objects.create(
            name="Public", client_id="public", client_secret="",
            client_type=Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            redirect_uris="https://public.example.com/callback", algorithm="RS256",
        )
        self.assertEqual(self.send([self.event()], auth=basic("public", "")).status_code, 401)

    def test_admin_session_is_not_enough(self):
        staff = User.objects.create_user("staff@example.com", "pw-long-enough-123", is_staff=True)
        self.client.force_authenticate(staff)
        self.assertEqual(self.client.post(URL, {"events": [self.event()]}, format="json").status_code, 403)


class IngestTests(ActivityTestCase):
    def test_stores_events(self):
        event = self.event()
        response = self.send([event])
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json(), {"received": 1})
        row = UserActivity.objects.get()
        self.assertEqual(
            (row.application, row.client_id, row.service_name, str(row.event_id), row.user, str(row.sub)),
            (self.kagoj, "kagoj", "Kagoj", event["id"], self.alice, str(self.alice.pk)),
        )
        self.assertEqual((row.ip_address, row.method, row.path, row.status), ("203.0.113.7", "GET", "/api/users/profile/", 200))
        self.assertEqual(row.occurred_at.isoformat(), "2026-12-14T05:00:00+00:00")

    def test_service_comes_from_the_credentials(self):
        self.send([self.event(client_id="jiggasha")], auth=basic("kagoj", SECRET))
        self.assertEqual(UserActivity.objects.get().client_id, "kagoj")

    def test_resent_events_are_stored_once(self):
        events = [self.event(), self.event()]
        self.send(events)
        self.assertEqual(self.send(events).status_code, 200)
        self.assertEqual(UserActivity.objects.count(), 2)

    def test_same_event_id_from_two_services_is_two_rows(self):
        event = self.event()
        self.send([event])
        self.send([event], auth=basic("jiggasha", "jiggasha-secret"))
        self.assertEqual(sorted(UserActivity.objects.values_list("client_id", flat=True)), ["jiggasha", "kagoj"])

    def test_query_string_is_dropped(self):
        self.send([self.event(path="/api/search/?q=secret&token=abc")])
        self.assertEqual(UserActivity.objects.get().path, "/api/search/")

    def test_unknown_user_keeps_sub(self):
        sub = str(uuid.uuid4())
        self.send([self.event(sub=sub)])
        row = UserActivity.objects.get()
        self.assertIsNone(row.user)
        self.assertEqual(str(row.sub), sub)

    def test_ip_is_optional(self):
        event = self.event()
        del event["ip"]
        self.assertEqual(self.send([event]).status_code, 200)
        self.assertIsNone(UserActivity.objects.get().ip_address)

    def test_invalid_batches_are_rejected_whole(self):
        for label, events in {
            "empty": [],
            "bad sub": [self.event(), self.event(sub="not-a-uuid")],
            "bad ip": [self.event(ip="999.1.1.1")],
            "bad method": [self.event(method="BREW")],
            "bad status": [self.event(status=42)],
            "relative path": [self.event(path="api/x/")],
            "bad time": [self.event(time="yesterday")],
            "too many": [self.event() for _ in range(MAX_EVENTS_PER_BATCH + 1)],
        }.items():
            with self.subTest(label):
                response = self.send(events)
                self.assertEqual(response.status_code, 400)
                self.assertIn("errors", response.json())
        self.assertFalse(UserActivity.objects.exists())

    def test_deleting_the_user_or_service_keeps_the_row(self):
        self.send([self.event()])
        self.alice.delete()
        self.kagoj.delete()
        row = UserActivity.objects.get()
        self.assertEqual((row.user, row.application, row.client_id, row.service_name), (None, None, "kagoj", "Kagoj"))


class DashboardListTests(ActivityTestCase):
    def setUp(self):
        super().setUp()
        self.bob = User.objects.create_user("bob@example.com", "pw-long-enough-123")
        self.send([
            self.event(time="2026-12-14T05:00:00Z"),
            self.event(sub=str(self.bob.pk), method="POST", path="/api/ocr/", status=402, time="2026-12-14T06:00:00Z"),
        ])
        self.send([self.event(status=500, time="2026-12-14T07:00:00Z")], auth=basic("jiggasha", "jiggasha-secret"))
        self.staff = User.objects.create_user("staff@example.com", "pw-long-enough-123", is_staff=True)
        self.admin = APIClient()
        self.admin.force_authenticate(self.staff)

    def list(self, **params):
        response = self.admin.get(reverse("dashboard:user-activity"), params)
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()["results"]

    def test_staff_only(self):
        self.assertEqual(APIClient().get(reverse("dashboard:user-activity")).status_code, 401)
        client = APIClient()
        client.force_authenticate(self.bob)
        self.assertEqual(client.get(reverse("dashboard:user-activity")).status_code, 403)

    def test_newest_first_with_user_and_service(self):
        rows = self.list()
        self.assertEqual([row["status"] for row in rows], [500, 402, 200])
        self.assertEqual(rows[0]["service"], {"id": self.jiggasha.pk, "name": "Jiggasha", "client_id": "jiggasha"})
        self.assertEqual(rows[0]["user"], {"id": str(self.alice.pk), "email": "alice@example.com", "name": "Alice"})
        self.assertEqual(
            {key: rows[1][key] for key in ("ip_address", "method", "path", "sub")},
            {"ip_address": "203.0.113.7", "method": "POST", "path": "/api/ocr/", "sub": str(self.bob.pk)},
        )

    def test_filters(self):
        self.assertEqual(len(self.list(user=str(self.alice.pk))), 2)
        self.assertEqual(len(self.list(email="BOB@example.com")), 1)
        self.assertEqual(len(self.list(service="kagoj")), 2)
        self.assertEqual(len(self.list(method="post")), 1)
        self.assertEqual(len(self.list(status="4xx")), 1)
        self.assertEqual(len(self.list(status="500")), 1)

    def test_bad_filters(self):
        response = self.admin.get(reverse("dashboard:user-activity"), {"user": "x", "method": "BREW", "status": "abc"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(set(response.json()), {"user", "method", "status"})

    def test_deleted_user_still_findable_by_id(self):
        bob_id = str(self.bob.pk)
        self.bob.delete()
        rows = self.list(user=bob_id)
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["user"])
