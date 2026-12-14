from axes.models import AccessAttempt, AccessFailureLog, AccessLog
from django.core.exceptions import ObjectDoesNotExist, ValidationError as DjangoValidationError
from django.core.validators import URLValidator
from oauth2_provider.models import get_application_model
from oauth2_provider.settings import oauth2_settings
from rest_framework import serializers

from accounts.models import LoginService, User
from clients.models import UserActivity
from clients.sessions import applications_signed_in

from .lockouts import is_locked_out
from .models import AuditLog


class AdminUserListSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = (
            "id", "email", "first_name", "last_name", "email_verified",
            "is_active", "is_staff", "date_joined", "last_login", "last_login_method",
        )
        read_only_fields = fields


class AdminUserDetailSerializer(AdminUserListSerializer):
    locked_out = serializers.SerializerMethodField()
    signed_in_apps = serializers.SerializerMethodField()
    recent_logins = serializers.SerializerMethodField()
    picture = serializers.CharField(source="picture_url", read_only=True)

    class Meta(AdminUserListSerializer.Meta):
        fields = AdminUserListSerializer.Meta.fields + (
            "phone_number", "address", "picture", "locked_out", "signed_in_apps", "recent_logins",
        )
        read_only_fields = fields

    def get_locked_out(self, user) -> bool:
        return is_locked_out(user)

    def get_signed_in_apps(self, user) -> list[dict]:
        return [
            {"id": app.pk, "name": app.name, "client_id": app.client_id}
            for app in applications_signed_in(user)
        ]

    def get_recent_logins(self, user) -> list[dict]:
        logins = AccessLog.objects.filter(username=user.email).order_by("-attempt_time")[:10]
        return LoginSerializer(logins, many=True).data


class AdminUserUpdateSerializer(serializers.ModelSerializer):
    """The only fields an admin may change here. Never password or email (is_superuser follows is_staff)."""

    class Meta:
        model = User
        fields = ("first_name", "last_name", "phone_number", "address", "is_active", "is_staff", "email_verified")
        extra_kwargs = {field: {"required": False} for field in fields}


class AdminSetPasswordSerializer(serializers.Serializer):
    new_password = serializers.CharField(write_only=True, trim_whitespace=False)


# How someone signed in, told apart by the URL axes recorded for the login.
LOGIN_METHOD_GOOGLE = "google"
LOGIN_METHOD_PASSWORD = "password"
GOOGLE_LOGIN_PATH = "/api/auth/google/callback/"


def login_method(path_info):
    return LOGIN_METHOD_GOOGLE if path_info == GOOGLE_LOGIN_PATH else LOGIN_METHOD_PASSWORD


class LoginMethodMixin(serializers.Serializer):
    method = serializers.SerializerMethodField(help_text='"password" (email + password) or "google".')

    def get_method(self, row) -> str:
        return login_method(row.path_info)


DJANGO_ADMIN_LOGIN_PATH = "/admin/login/"
SSO_PORTAL = {"id": None, "name": "SSO portal", "client_id": None}
DJANGO_ADMIN = {"id": None, "name": "Django admin", "client_id": None}


class LoginListSerializer(serializers.ListSerializer):
    """Loads the service of every login on the page in one query."""

    def to_representation(self, data):
        rows = list(data.all() if hasattr(data, "all") else data)
        self._context["login_services"] = {
            record.access_log_id: record
            for record in LoginService.objects.filter(access_log__in=rows).select_related("application")
        }
        return super().to_representation(rows)


class LoginSerializer(LoginMethodMixin, serializers.ModelSerializer):
    service = serializers.SerializerMethodField(
        help_text='The app the user was signing in to: {"id", "name", "client_id"}. '
                  '"SSO portal" = signed in on the SSO site itself; null = logged before this was recorded.'
    )

    class Meta:
        model = AccessLog
        fields = ("username", "method", "service", "ip_address", "user_agent", "attempt_time", "logout_time")
        list_serializer_class = LoginListSerializer

    def get_service(self, row) -> dict | None:
        services = self.context.get("login_services")
        if services is not None:
            record = services.get(row.pk)
        else:
            record = LoginService.objects.select_related("application").filter(access_log=row).first()
        if record is None:
            return DJANGO_ADMIN if row.path_info == DJANGO_ADMIN_LOGIN_PATH else None
        if not record.client_id:
            return SSO_PORTAL
        name = record.application.name if record.application else record.service_name
        return {"id": record.application_id, "name": name, "client_id": record.client_id}


class FailedLoginSerializer(LoginMethodMixin, serializers.ModelSerializer):
    # Failed Google sign-ins are refused before any login happens, so these are all password attempts.
    class Meta:
        model = AccessFailureLog
        fields = ("username", "method", "ip_address", "user_agent", "attempt_time", "locked_out")


class LockoutSerializer(serializers.ModelSerializer):
    class Meta:
        model = AccessAttempt
        fields = ("username", "ip_address", "failures_since_start", "attempt_time")


class AuditLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditLog
        fields = (
            "id", "actor_email", "action", "target_user", "target_email", "target_label",
            "changes", "ip_address", "created_at",
        )


class UserActivitySerializer(serializers.ModelSerializer):
    """One API call a user made to a service, as that service reported it."""

    service = serializers.SerializerMethodField(help_text='{"id", "name", "client_id"}; id is null if the service was deleted.')
    user = serializers.SerializerMethodField(help_text='{"id", "email", "name"}; null if the account was deleted (sub remains).')

    class Meta:
        model = UserActivity
        fields = ("id", "occurred_at", "service", "user", "sub", "ip_address", "method", "path", "status")

    def get_service(self, row) -> dict:
        name = row.application.name if row.application else row.service_name
        return {"id": row.application_id, "name": name, "client_id": row.client_id}

    def get_user(self, row) -> dict | None:
        if row.user is None:
            return None
        return {"id": str(row.user.pk), "email": row.user.email, "name": row.user.get_full_name()}


# --- Services (OIDC client applications) ---

Application = get_application_model()


class ServiceSerializer(serializers.ModelSerializer):
    """A connected service as the dashboard shows it. The secret is never included (it is stored hashed)."""

    redirect_uris = serializers.SerializerMethodField()
    post_logout_redirect_uris = serializers.SerializerMethodField()
    backchannel_logout_uri = serializers.SerializerMethodField()
    signed_in_users = serializers.SerializerMethodField()

    class Meta:
        model = Application
        fields = (
            "id", "name", "client_id", "redirect_uris", "post_logout_redirect_uris",
            "backchannel_logout_uri", "signed_in_users", "created",
        )
        read_only_fields = fields

    def get_redirect_uris(self, app):
        return app.redirect_uris.split()

    def get_post_logout_redirect_uris(self, app):
        return app.post_logout_redirect_uris.split()

    def get_backchannel_logout_uri(self, app):
        try:
            return app.logout_config.backchannel_logout_uri
        except ObjectDoesNotExist:
            return ""

    def get_signed_in_users(self, app):
        return self.context.get("signed_in", {}).get(app.pk, 0)


def _redirect_uri_message(message):
    """django-oauth-toolkit's wording ("redirect uri URI Validation error. invalid_scheme: x") in plain words."""
    text = str(message)
    uri = text.rsplit(": ", 1)[-1] if ": " in text else ""
    schemes = " or ".join(oauth2_settings.ALLOWED_REDIRECT_URI_SCHEMES)
    if "invalid_scheme" in text:
        return f"{uri} must be a full URL starting with {schemes}://."
    if "fragment" in text:
        return f"{uri} can't contain a #fragment."
    if "missing host" in text:
        return f"{uri} is missing a host name."
    if "Enter a valid URL" in text:
        return f"{uri} is not a valid URL."
    return text


class ServiceWriteSerializer(serializers.Serializer):
    """What an admin may set when registering or editing a service. Everything else is fixed (see ServiceCreateView)."""

    name = serializers.CharField(max_length=255)
    redirect_uris = serializers.ListField(child=serializers.CharField(), allow_empty=False)
    post_logout_redirect_uris = serializers.ListField(child=serializers.CharField(), required=False)
    backchannel_logout_uri = serializers.URLField(max_length=500, required=False, allow_blank=True)

    def validate_name(self, value):
        value = value.strip()
        clash = Application.objects.filter(name__iexact=value)
        if self.instance is not None:
            clash = clash.exclude(pk=self.instance.pk)
        if clash.exists():
            raise serializers.ValidationError("A service with this name already exists.")
        return value

    @staticmethod
    def _uris(values):
        """Trimmed, de-duplicated, order kept. Stored space-separated, so a space inside one is refused."""
        cleaned = []
        for value in values:
            value = value.strip()
            if not value:
                continue
            if any(char.isspace() for char in value):
                raise serializers.ValidationError(f"{value!r} contains a space.")
            if value not in cleaned:
                cleaned.append(value)
        return cleaned

    def validate_redirect_uris(self, values):
        uris = self._uris(values)
        if not uris:
            raise serializers.ValidationError("Add at least one redirect URI.")
        # The same checks as in Django admin (allowed schemes, no fragments, wildcards).
        probe = Application(
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            algorithm=Application.RS256_ALGORITHM,
            redirect_uris=" ".join(uris),
        )
        try:
            probe.clean()
        except DjangoValidationError as exc:
            messages = exc.message_dict.get("redirect_uris")
            if messages:
                raise serializers.ValidationError([_redirect_uri_message(message) for message in messages])
        return uris

    def validate_post_logout_redirect_uris(self, values):
        uris = self._uris(values)
        validator = URLValidator(schemes=oauth2_settings.ALLOWED_REDIRECT_URI_SCHEMES)
        for uri in uris:
            try:
                validator(uri)
            except DjangoValidationError:
                raise serializers.ValidationError(f"{uri!r} is not a valid URL ({', '.join(oauth2_settings.ALLOWED_REDIRECT_URI_SCHEMES)} only).")
        return uris


class ServiceUserCountsQuerySerializer(serializers.Serializer):
    """Query parameters for GET /api/admin/services/user-counts/."""

    search = serializers.CharField(required=False, allow_blank=True, default="")
    from_date = serializers.DateField(required=False, source="from", help_text="YYYY-MM-DD, inclusive.")
    to_date = serializers.DateField(required=False, source="to", help_text="YYYY-MM-DD, inclusive.")

    def to_internal_value(self, data):
        # The URL uses ?from= and ?to= ("from" is a Python keyword, so the fields are renamed).
        data = {key: value for key, value in data.items()}
        if "from" in data:
            data["from_date"] = data.pop("from")
        if "to" in data:
            data["to_date"] = data.pop("to")
        return super().to_internal_value(data)

    def validate(self, attrs):
        if attrs.get("from") and attrs.get("to") and attrs["from"] > attrs["to"]:
            raise serializers.ValidationError({"from": "Must be on or before 'to'."})
        return attrs
