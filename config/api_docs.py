"""
Swagger / OpenAPI descriptions for the API (served at /api/docs/, staff only).

Kept here, apart from the views, so the views stay plain. Imported from config/urls.py.
"""
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view, inline_serializer
from rest_framework import serializers

from accounts import views as auth
from clients import activity
from accounts.serializers import (
    EmailSerializer,
    EmailVerificationSerializer,
    PasswordResetConfirmSerializer,
    RegisterSerializer,
    UserSerializer,
)
from dashboard import views as admin
from dashboard.serializers import (
    AdminSetPasswordSerializer,
    AdminUserDetailSerializer,
    AdminUserUpdateSerializer,
    ServiceSerializer,
    ServiceWriteSerializer,
)


class IdPSessionScheme(OpenApiAuthenticationExtension):
    """Our session cookie. Log in (POST /api/auth/login/ or /admin/) and the browser sends it."""

    target_class = "accounts.authentication.IdPSessionAuthentication"
    name = "idpSession"

    def get_security_definition(self, auto_schema):
        return {"type": "apiKey", "in": "cookie", "name": "idp_session"}


class ClientCredentialsScheme(OpenApiAuthenticationExtension):
    """A client service calling server to server: HTTP Basic with client_id:client_secret."""

    target_class = "clients.authentication.ClientCredentialsAuthentication"
    name = "clientCredentials"

    def get_security_definition(self, auto_schema):
        return {"type": "http", "scheme": "basic", "description": "client_id:client_secret of a confidential service."}


def message(name):
    return inline_serializer(name, {"detail": serializers.CharField()})


def query(name, description, enum=None, type=str):
    return OpenApiParameter(name, type, OpenApiParameter.QUERY, description=description, enum=enum)


ERRORS = OpenApiTypes.OBJECT  # {"errors": {...}} or {"detail": ..., "code": ...}
NO_BODY = {204: None}

# --- Auth API (/api/auth/) ---

AUTH = ["auth"]
extend_schema_view(get=extend_schema(
    tags=AUTH, summary="Set the CSRF cookie (call first)", responses=NO_BODY,
))(auth.CsrfTokenView)
extend_schema_view(post=extend_schema(
    tags=AUTH, summary="Log in",
    request=inline_serializer("LoginRequest", {
        "email": serializers.EmailField(),
        "password": serializers.CharField(),
        "next": serializers.CharField(required=False, help_text="Same-site URL to go to after login."),
    }),
    responses={
        200: inline_serializer("LoginResponse", {"user": UserSerializer(), "redirect_to": serializers.CharField()}),
        400: ERRORS, 429: ERRORS,
    },
))(auth.LoginView)
extend_schema_view(post=extend_schema(
    tags=AUTH, summary="Log out of the IdP and every app", request=None, responses=NO_BODY,
))(auth.LogoutView)
extend_schema_view(get=extend_schema(tags=AUTH, summary="Current user", responses=UserSerializer))(auth.MeView)
extend_schema_view(post=extend_schema(
    tags=AUTH, summary="Register", request=RegisterSerializer,
    responses={202: message("RegisterResponse"), 400: ERRORS, 429: ERRORS},
))(auth.RegisterView)
extend_schema_view(post=extend_schema(
    tags=AUTH, summary="Verify email with the emailed token", request=EmailVerificationSerializer,
    responses={200: message("VerifyEmailResponse"), 400: ERRORS},
))(auth.VerifyEmailView)
extend_schema_view(post=extend_schema(
    tags=AUTH, summary="Resend the verification email", request=EmailSerializer,
    responses={202: message("ResendVerificationResponse")},
))(auth.ResendVerificationView)
extend_schema_view(post=extend_schema(
    tags=AUTH, summary="Request a password reset email", request=EmailSerializer,
    responses={202: message("PasswordResetResponse")},
))(auth.PasswordResetRequestView)
extend_schema_view(post=extend_schema(
    tags=AUTH, summary="Set a new password with the emailed token", request=PasswordResetConfirmSerializer,
    responses={200: message("PasswordResetConfirmResponse"), 400: ERRORS},
))(auth.PasswordResetConfirmView)

GOOGLE_ERRORS = (
    "On failure it redirects to `/login/?error=<code>&next=...`. Codes: `google_cancelled`, "
    "`google_failed`, `google_email_unverified`, `google_no_email`, `google_account_mismatch`, "
    "`account_disabled`."
)
extend_schema_view(get=extend_schema(
    tags=AUTH, summary="Continue with Google (start)",
    description=(
        "Open in the browser (a link or `window.location`, not fetch). Redirects to Google. "
        "After Google, the user ends up signed in to the IdP and is sent to `next`. "
        "404 `google_disabled` if Google isn't configured."
    ),
    parameters=[query("next", "Same-site URL to go to after sign-in, e.g. the /o/authorize/ URL.")],
    responses={302: None, 404: ERRORS},
))(auth.GoogleLoginView)
extend_schema_view(get=extend_schema(
    tags=AUTH, summary="Continue with Google (Google redirects here)",
    description="Called by Google, not by your code. Signs the user in and redirects to `next`. " + GOOGLE_ERRORS,
    responses={302: None},
))(auth.GoogleCallbackView)

# --- Admin dashboard API (/api/admin/), staff only ---

USERS, SERVICES, SECURITY = ["admin: users"], ["admin: services"], ["admin: security"]
extend_schema_view(get=extend_schema(
    tags=["admin: overview"], summary="Dashboard numbers", responses=OpenApiTypes.OBJECT,
))(admin.StatsView)
extend_schema_view(get=extend_schema(
    tags=USERS, summary="List users",
    parameters=[
        query("search", "Email, first or last name contains this."),
        query("role", "Filter by role.", enum=["all", "staff", "non_staff"]),
        query("is_staff", "true / false (same as role=staff / role=non_staff).", type=bool),
        query("is_active", "true / false", type=bool),
        query("email_verified", "true / false", type=bool),
        query("ordering", "Sort order.", enum=["date_joined", "-date_joined", "last_login", "-last_login", "email", "-email"]),
    ],
))(admin.UserListView)
extend_schema_view(
    get=extend_schema(tags=USERS, summary="User details"),
    patch=extend_schema(
        tags=USERS, summary="Change a user (name, active, staff, email verified)",
        description="Deactivating logs the user out of every app. Not allowed on your own account.",
        request=AdminUserUpdateSerializer, responses={200: AdminUserDetailSerializer, 400: ERRORS, 403: ERRORS},
    ),
)(admin.UserDetailView)
extend_schema_view(post=extend_schema(
    tags=USERS, summary="Force logout from every app", request=None, responses=NO_BODY,
))(admin.ForceLogoutView)
extend_schema_view(post=extend_schema(
    tags=USERS, summary="Set a new password",
    description="The user is logged out everywhere and any lockout is cleared.",
    request=AdminSetPasswordSerializer, responses={204: None, 400: ERRORS, 403: ERRORS},
))(admin.SetPasswordView)
extend_schema_view(post=extend_schema(
    tags=USERS, summary="Clear a brute-force lockout", request=None, responses=NO_BODY,
))(admin.UnlockView)
extend_schema_view(post=extend_schema(
    tags=USERS, summary="Email the user a password reset link", request=None, responses={202: None, 400: ERRORS},
))(admin.SendPasswordResetView)

extend_schema_view(
    get=extend_schema(tags=SERVICES, summary="List services (client apps)"),
    post=extend_schema(
        tags=SERVICES, summary="Register a service",
        description="Response = the service fields plus `client_secret`, shown once only.",
        request=ServiceWriteSerializer, responses={201: ServiceSerializer, 400: ERRORS},
    ),
)(admin.ServiceListCreateView)
extend_schema_view(
    get=extend_schema(tags=SERVICES, summary="Service details"),
    patch=extend_schema(
        tags=SERVICES, summary="Change a service", request=ServiceWriteSerializer,
        responses={200: ServiceSerializer, 400: ERRORS},
    ),
)(admin.ServiceDetailView)
SERVICE_USER_COUNTS = inline_serializer("ServiceUserCount", {
    "id": serializers.IntegerField(), "name": serializers.CharField(),
    "client_id": serializers.CharField(), "users": serializers.IntegerField(),
}, many=True)
extend_schema_view(get=extend_schema(
    tags=SERVICES, summary="Users per service (for a graph and a table)",
    description=(
        "Number of different users who signed in to each service. With from/to, only sign-ins "
        "during those days count; without them, all time. Sorted by users, most first. "
        "`total_users` = different people across the listed services (not the sum)."
    ),
    parameters=[
        query("from", "Start date, YYYY-MM-DD (inclusive).", type=OpenApiTypes.DATE),
        query("to", "End date, YYYY-MM-DD (inclusive).", type=OpenApiTypes.DATE),
        query("search", "Service name or client ID contains this."),
    ],
    responses={
        200: inline_serializer("ServiceUserCounts", {
            "from": serializers.DateField(allow_null=True), "to": serializers.DateField(allow_null=True),
            "search": serializers.CharField(), "total_users": serializers.IntegerField(),
            "results": SERVICE_USER_COUNTS,
        }),
        400: ERRORS,
    },
))(admin.ServiceUserCountsView)
extend_schema_view(post=extend_schema(
    tags=SERVICES, summary="Issue a new client secret (old one stops working)", request=None,
    responses=inline_serializer("RotatedSecret", {"client_secret": serializers.CharField()}),
))(admin.ServiceRotateSecretView)

extend_schema_view(get=extend_schema(
    tags=SECURITY, summary="Login history",
    parameters=[query("result", "Successful or failed logins.", enum=["success", "failed"]),
                query("email", "Only this email."),
                query("method", "Only sign-ins with this method.", enum=["password", "google"])],
))(admin.LoginActivityView)
extend_schema_view(get=extend_schema(tags=SECURITY, summary="Locked-out email + IP pairs"))(admin.LockoutListView)
extend_schema_view(get=extend_schema(
    tags=SECURITY, summary="Audit log", parameters=[query("user", "Only actions on this user id.")],
))(admin.AuditLogListView)
extend_schema_view(get=extend_schema(
    tags=SECURITY, summary="User activity: API calls users made to services",
    description="Reported by the services (POST /api/clients/activity/). Newest first.",
    parameters=[
        query("user", "Only this user id (also finds deleted accounts)."),
        query("email", "Only this user's email (full address)."),
        query("service", "Only this service's client ID."),
        query("method", "Only this HTTP method.", enum=list(activity.HTTP_METHODS)),
        query("status", "A status code (e.g. 404) or a class: 2xx, 3xx, 4xx, 5xx."),
    ],
))(admin.UserActivityListView)

# --- Client services (/api/clients/), server to server ---

extend_schema_view(post=extend_schema(
    tags=["client services"], summary="Report users' API calls (user activity)",
    description=(
        "Send batches of the API calls signed-in users made to your service (up to "
        f"{activity.MAX_EVENTS_PER_BATCH} per request). Authenticate with HTTP Basic "
        "(client_id:client_secret). Give each call a stable UUID `id`: resending a batch "
        "after an error doesn't create duplicates. Don't send query strings or bodies."
    ),
    request=activity.ActivityBatchSerializer,
    responses={200: inline_serializer("ActivityReceived", {"received": serializers.IntegerField()}), 400: ERRORS, 401: ERRORS},
))(activity.ActivityIngestView)
