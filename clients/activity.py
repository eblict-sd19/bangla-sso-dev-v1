"""
User activity: client services report the API calls their signed-in users make
(POST /api/activity/), and admins see them in the dashboard.

The SSO never sees those calls itself: services verify SSO access tokens locally
with the JWKS. So each service sends batches of {id, sub, ip, method, path,
status, time}. The service is the one whose client credentials sent the batch,
never a value in the body, so one service can't report as another.
"""
from django.db import transaction
from rest_framework import serializers, status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import User

from .authentication import ClientCredentialsAuthentication, IsClientService
from .models import UserActivity

MAX_EVENTS_PER_BATCH = 500
HTTP_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")


class ActivityEventSerializer(serializers.Serializer):
    id = serializers.UUIDField(help_text="The service's id for this call; resending the same id is ignored.")
    sub = serializers.UUIDField(help_text="The user: the access token's sub.")
    ip = serializers.IPAddressField(required=False, allow_null=True, help_text="The user's IP address.")
    method = serializers.ChoiceField(choices=HTTP_METHODS)
    path = serializers.CharField(max_length=500, help_text="The API path, without the query string.")
    status = serializers.IntegerField(min_value=100, max_value=599, help_text="The HTTP status returned.")
    time = serializers.DateTimeField(help_text="When the call was handled (ISO 8601 with a time zone).")

    def validate_method(self, value):
        return value.upper()

    def validate_path(self, value):
        path = value.split("?", 1)[0]  # never store query strings: they can hold tokens or personal data
        if not path.startswith("/"):
            raise serializers.ValidationError("Must start with /.")
        return path


class ActivityBatchSerializer(serializers.Serializer):
    events = ActivityEventSerializer(many=True, allow_empty=False, max_length=MAX_EVENTS_PER_BATCH)


class ActivityIngestView(APIView):
    authentication_classes = [ClientCredentialsAuthentication]
    permission_classes = [IsClientService]

    def post(self, request):
        serializer = ActivityBatchSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)

        application = request.auth
        events = serializer.validated_data["events"]
        users = User.objects.in_bulk({event["sub"] for event in events})
        rows = [
            UserActivity(
                application=application,
                client_id=application.client_id,
                service_name=application.name,
                event_id=event["id"],
                user=users.get(event["sub"]),
                sub=event["sub"],
                ip_address=event.get("ip"),
                method=event["method"],
                path=event["path"],
                status=event["status"],
                occurred_at=event["time"],
            )
            for event in events
        ]
        with transaction.atomic():
            UserActivity.objects.bulk_create(rows, ignore_conflicts=True)  # retried events are already stored
        return Response({"received": len(rows)})
