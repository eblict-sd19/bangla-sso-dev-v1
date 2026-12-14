import uuid
from datetime import datetime, time, timedelta

from axes.models import AccessFailureLog, AccessLog
from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from oauth2_provider.generators import generate_client_secret
from oauth2_provider.models import get_access_token_model, get_application_model, get_refresh_token_model
from rest_framework import generics, status
from rest_framework.pagination import PageNumberPagination
from rest_framework.response import Response
from rest_framework.exceptions import ValidationError
from rest_framework.views import APIView

from accounts.emails import send_password_reset_email
from accounts.models import User
from accounts.serializers import password_errors
from accounts.services import unlock_user
from clients.activity import HTTP_METHODS
from clients.models import BackchannelLogoutDelivery, ClientLogoutConfig, UserActivity
from clients.sessions import end_idp_sessions, end_sso_session

from .audit import record, record_service
from .lockouts import active_lockouts
from .models import AuditLog
from .permissions import IsAdmin, NotSelf
from .serializers import (
    AdminSetPasswordSerializer,
    AdminUserDetailSerializer,
    AdminUserListSerializer,
    AdminUserUpdateSerializer,
    AuditLogSerializer,
    GOOGLE_LOGIN_PATH,
    LOGIN_METHOD_GOOGLE,
    LOGIN_METHOD_PASSWORD,
    FailedLoginSerializer,
    LockoutSerializer,
    LoginSerializer,
    ServiceSerializer,
    ServiceUserCountsQuerySerializer,
    ServiceWriteSerializer,
    UserActivitySerializer,
)


class AdminPagination(PageNumberPagination):
    page_size = 25
    page_size_query_param = "page_size"
    max_page_size = 100


def _bool_param(request, name):
    value = request.query_params.get(name)
    if value in ("true", "1"):
        return True
    if value in ("false", "0"):
        return False
    return None


@method_decorator(never_cache, name="dispatch")
class AdminAPIView(APIView):
    permission_classes = [IsAdmin]


@method_decorator(never_cache, name="dispatch")
class AdminListView(generics.ListAPIView):
    permission_classes = [IsAdmin]
    pagination_class = AdminPagination


# --- Overview ---

def _signed_in_users_per_app():
    """{app_id: number of users with a live refresh token or unexpired access token}."""
    users_by_app = {}
    live_tokens = (
        get_refresh_token_model().objects.filter(revoked__isnull=True),
        get_access_token_model().objects.filter(expires__gt=timezone.now()),
    )
    for tokens in live_tokens:
        for app_id, user_id in tokens.values_list("application_id", "user_id").distinct():
            if app_id and user_id:
                users_by_app.setdefault(app_id, set()).add(user_id)
    return {app_id: len(users) for app_id, users in users_by_app.items()}


class StatsView(AdminAPIView):
    def get(self, request):
        now = timezone.now()
        today = now.replace(hour=0, minute=0, second=0, microsecond=0)

        users = User.objects.aggregate(
            total=Count("pk"),
            active=Count("pk", filter=Q(is_active=True)),
            inactive=Count("pk", filter=Q(is_active=False)),
            verified=Count("pk", filter=Q(email_verified=True)),
            unverified=Count("pk", filter=Q(email_verified=False)),
            staff=Count("pk", filter=Q(is_staff=True)),
            new_today=Count("pk", filter=Q(date_joined__gte=today)),
            new_7_days=Count("pk", filter=Q(date_joined__gte=now - timedelta(days=7))),
            new_30_days=Count("pk", filter=Q(date_joined__gte=now - timedelta(days=30))),
        )

        signed_in = _signed_in_users_per_app()
        apps = [
            {"id": app.pk, "name": app.name, "client_id": app.client_id,
             "signed_in_users": signed_in.get(app.pk, 0)}
            for app in get_application_model().objects.order_by("name")
        ]

        deliveries = BackchannelLogoutDelivery.objects.aggregate(
            pending=Count("pk", filter=Q(status=BackchannelLogoutDelivery.Status.PENDING)),
            failed=Count("pk", filter=Q(status=BackchannelLogoutDelivery.Status.FAILED)),
        )

        return Response({
            "users": users,
            "logins": {
                "successful_today": AccessLog.objects.filter(attempt_time__gte=today).count(),
                "failed_today": AccessFailureLog.objects.filter(attempt_time__gte=today).count(),
                "locked_out_now": active_lockouts().count(),
            },
            "apps": {"total": len(apps), "items": apps},
            "backchannel_logout": deliveries,
        })


# --- Users ---

ROLE_ALL = "all"
ROLE_FILTERS = {                 # ?role= on the users list
    ROLE_ALL: {},
    "staff": {"is_staff": True},
    "non_staff": {"is_staff": False},
}


class UserListView(AdminListView):
    """?search=, ?role=all|staff|non_staff (or ?is_staff=true|false), ?is_active=, ?email_verified=, ?ordering=, ?page="""

    serializer_class = AdminUserListSerializer
    ordering_fields = {"date_joined", "-date_joined", "last_login", "-last_login", "email", "-email"}

    def get_queryset(self):
        queryset = User.objects.all()
        search = self.request.query_params.get("search", "").strip()
        if search:
            queryset = queryset.filter(
                Q(email__icontains=search) | Q(first_name__icontains=search) | Q(last_name__icontains=search)
            )
        for field in ("is_active", "email_verified", "is_staff"):
            value = _bool_param(self.request, field)
            if value is not None:
                queryset = queryset.filter(**{field: value})
        role = self.request.query_params.get("role", ROLE_ALL)
        if role not in ROLE_FILTERS:
            raise ValidationError({"role": f"Must be one of: {', '.join(ROLE_FILTERS)}."})
        queryset = queryset.filter(**ROLE_FILTERS[role])
        ordering = self.request.query_params.get("ordering", "-date_joined")
        if ordering not in self.ordering_fields:
            ordering = "-date_joined"
        return queryset.order_by(ordering, "pk")


@method_decorator(never_cache, name="dispatch")
class UserDetailView(generics.RetrieveUpdateAPIView):
    queryset = User.objects.all()
    http_method_names = ["get", "patch", "options"]

    def get_permissions(self):
        if self.request.method == "PATCH":
            return [IsAdmin(), NotSelf()]
        return [IsAdmin()]

    def get_serializer_class(self):
        if self.request.method == "PATCH":
            return AdminUserUpdateSerializer
        return AdminUserDetailSerializer

    def update(self, request, *args, **kwargs):
        user = self.get_object()
        serializer = AdminUserUpdateSerializer(user, data=request.data, partial=True)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)

        changes = {
            field: {"from": getattr(user, field), "to": value}
            for field, value in serializer.validated_data.items()
            if getattr(user, field) != value
        }
        with transaction.atomic():
            serializer.save()
            if changes:
                record(request, AuditLog.Action.USER_UPDATED, user, changes)
            if changes.get("is_active", {}).get("to") is False:
                end_sso_session(user)     # revoke tokens in every app + back-channel logout
                end_idp_sessions(user)
        return Response(AdminUserDetailSerializer(user).data)


class UserActionView(AdminAPIView):
    """Base for POST /users/<id>/<action>/ support actions."""

    permission_classes = [IsAdmin, NotSelf]

    def get_user(self, pk):
        user = generics.get_object_or_404(User, pk=pk)
        self.check_object_permissions(self.request, user)
        return user


class ForceLogoutView(UserActionView):
    def post(self, request, pk):
        user = self.get_user(pk)
        with transaction.atomic():
            end_sso_session(user)
            end_idp_sessions(user)
            record(request, AuditLog.Action.USER_FORCE_LOGOUT, user)
        return Response(status=status.HTTP_204_NO_CONTENT)


class SetPasswordView(UserActionView):
    """Admin sets a new password. The user is signed out everywhere and must use the new one."""

    def post(self, request, pk):
        user = self.get_user(pk)
        serializer = AdminSetPasswordSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        new_password = serializer.validated_data["new_password"]
        errors = password_errors(new_password, user)
        if errors:
            return Response({"errors": {"new_password": errors}}, status=status.HTTP_400_BAD_REQUEST)

        with transaction.atomic():
            user.set_password(new_password)
            user.save(update_fields=["password"])
            end_sso_session(user)        # revoke tokens in every app + back-channel logout
            end_idp_sessions(user)
            unlock_user(user)            # clear any brute-force lockout
            record(request, AuditLog.Action.USER_PASSWORD_SET, user)  # never log the password
        return Response(status=status.HTTP_204_NO_CONTENT)


class UnlockView(UserActionView):
    def post(self, request, pk):
        user = self.get_user(pk)
        with transaction.atomic():
            unlock_user(user)
            record(request, AuditLog.Action.USER_UNLOCKED, user)
        return Response(status=status.HTTP_204_NO_CONTENT)


class SendPasswordResetView(UserActionView):
    def post(self, request, pk):
        user = self.get_user(pk)
        if not user.is_active or not user.has_usable_password():
            return Response(
                {"detail": "This account can't reset its password.", "code": "cannot_reset"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        send_password_reset_email(user)
        record(request, AuditLog.Action.USER_PASSWORD_RESET_SENT, user)
        return Response(status=status.HTTP_202_ACCEPTED)


# --- Services (OIDC client applications) ---

Application = get_application_model()


def _service_queryset():
    return Application.objects.select_related("logout_config").order_by("name")


def _service_context():
    return {"signed_in": _signed_in_users_per_app()}


@method_decorator(never_cache, name="dispatch")
class ServiceListCreateView(generics.ListCreateAPIView):
    """List services, or register one. Registration returns the client secret once: it is stored hashed."""

    permission_classes = [IsAdmin]
    pagination_class = AdminPagination
    serializer_class = ServiceSerializer

    def get_queryset(self):
        return _service_queryset()

    def get_serializer_context(self):
        return {**super().get_serializer_context(), **_service_context()}

    def create(self, request, *args, **kwargs):
        serializer = ServiceWriteSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        data = serializer.validated_data

        secret = generate_client_secret()  # saving hashes it, so keep the readable value
        with transaction.atomic():
            # Same settings as every service registered so far: a confidential authorization-code
            # client with RS256 ID tokens, and no consent screen (services here are trusted).
            app = Application.objects.create(
                name=data["name"],
                client_type=Application.CLIENT_CONFIDENTIAL,
                authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
                algorithm=Application.RS256_ALGORITHM,
                skip_authorization=True,
                redirect_uris=" ".join(data["redirect_uris"]),
                post_logout_redirect_uris=" ".join(data.get("post_logout_redirect_uris", [])),
                client_secret=secret,
            )
            if data.get("backchannel_logout_uri"):
                ClientLogoutConfig.objects.create(application=app, backchannel_logout_uri=data["backchannel_logout_uri"])
            record_service(request, AuditLog.Action.SERVICE_REGISTERED, app, {"client_id": app.client_id})

        body = ServiceSerializer(_service_queryset().get(pk=app.pk), context=_service_context()).data
        return Response({**body, "client_secret": secret}, status=status.HTTP_201_CREATED)


@method_decorator(never_cache, name="dispatch")
class ServiceDetailView(generics.RetrieveUpdateAPIView):
    permission_classes = [IsAdmin]
    http_method_names = ["get", "patch", "options"]
    serializer_class = ServiceSerializer

    def get_queryset(self):
        return _service_queryset()

    def get_serializer_context(self):
        return {**super().get_serializer_context(), **_service_context()}

    def update(self, request, *args, **kwargs):
        app = self.get_object()
        serializer = ServiceWriteSerializer(app, data=request.data, partial=True)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        data = serializer.validated_data

        before = ServiceSerializer(app).data
        with transaction.atomic():
            if "name" in data:
                app.name = data["name"]
            if "redirect_uris" in data:
                app.redirect_uris = " ".join(data["redirect_uris"])
            if "post_logout_redirect_uris" in data:
                app.post_logout_redirect_uris = " ".join(data["post_logout_redirect_uris"])
            app.save()
            if "backchannel_logout_uri" in data:
                uri = data["backchannel_logout_uri"]
                if uri:
                    ClientLogoutConfig.objects.update_or_create(application=app, defaults={"backchannel_logout_uri": uri})
                else:
                    ClientLogoutConfig.objects.filter(application=app).delete()

            app = _service_queryset().get(pk=app.pk)
            after = ServiceSerializer(app).data
            changes = {
                field: {"from": before[field], "to": after[field]}
                for field in data
                if before[field] != after[field]
            }
            if changes:
                record_service(request, AuditLog.Action.SERVICE_UPDATED, app, changes)
        return Response(ServiceSerializer(app, context=_service_context()).data)


class ServiceRotateSecretView(AdminAPIView):
    """Issue a new client secret (shown once). The old one stops working immediately."""

    def post(self, request, pk):
        app = generics.get_object_or_404(Application, pk=pk)
        secret = generate_client_secret()
        with transaction.atomic():
            app.client_secret = secret
            app.save()
            record_service(request, AuditLog.Action.SERVICE_SECRET_ROTATED, app)  # never log the secret
        return Response({"client_secret": secret})


def _start_of_day(day):
    return timezone.make_aware(datetime.combine(day, time.min))


class ServiceUserCountsView(AdminAPIView):
    """
    How many different users have signed in to each service: for a graph and a table.

    ?from= / ?to= (YYYY-MM-DD, inclusive) count only users who signed in during those days;
    without them, all time. ?search= matches the service name or client ID.

    Counted from refresh tokens: one is issued at every sign-in (and every refresh), and
    revoked ones are kept, so they remain a record of who used which service.
    """

    def get(self, request):
        query = ServiceUserCountsQuerySerializer(data=request.query_params)
        if not query.is_valid():
            return Response({"errors": query.errors}, status=status.HTTP_400_BAD_REQUEST)
        params = query.validated_data

        services = Application.objects.order_by("name")
        if params["search"].strip():
            term = params["search"].strip()
            services = services.filter(Q(name__icontains=term) | Q(client_id__icontains=term))

        tokens = get_refresh_token_model().objects.filter(application__in=services, user__isnull=False)
        if params.get("from"):
            tokens = tokens.filter(created__gte=_start_of_day(params["from"]))
        if params.get("to"):
            tokens = tokens.filter(created__lt=_start_of_day(params["to"] + timedelta(days=1)))

        counts = dict(
            tokens.values("application_id").annotate(users=Count("user", distinct=True)).values_list("application_id", "users")
        )
        results = sorted(
            (
                {"id": app.pk, "name": app.name, "client_id": app.client_id, "users": counts.get(app.pk, 0)}
                for app in services
            ),
            key=lambda row: (-row["users"], row["name"].lower()),
        )
        return Response({
            "from": params.get("from"),
            "to": params.get("to"),
            "search": params["search"].strip(),
            "total_users": tokens.values("user").distinct().count(),  # different people, not a sum
            "results": results,
        })


# --- Security monitoring ---

class LoginActivityView(AdminListView):
    """?result=success (default) or ?result=failed, optional ?email=, ?method=password|google."""

    def failed(self):
        return self.request.query_params.get("result") == "failed"

    def get_serializer_class(self):
        return FailedLoginSerializer if self.failed() else LoginSerializer

    def get_queryset(self):
        model = AccessFailureLog if self.failed() else AccessLog
        queryset = model.objects.order_by("-attempt_time")
        email = self.request.query_params.get("email", "").strip().lower()
        if email:
            queryset = queryset.filter(username=email)
        method = self.request.query_params.get("method")
        if method == LOGIN_METHOD_GOOGLE:
            queryset = queryset.filter(path_info=GOOGLE_LOGIN_PATH)
        elif method == LOGIN_METHOD_PASSWORD:
            queryset = queryset.exclude(path_info=GOOGLE_LOGIN_PATH)
        elif method:
            raise ValidationError({"method": "Must be password or google."})
        return queryset


class LockoutListView(AdminListView):
    serializer_class = LockoutSerializer

    def get_queryset(self):
        return active_lockouts().order_by("-attempt_time")


class AuditLogListView(AdminListView):
    serializer_class = AuditLogSerializer

    def get_queryset(self):
        queryset = AuditLog.objects.all()
        user_id = self.request.query_params.get("user")
        if user_id:
            queryset = queryset.filter(target_user_id=user_id)
        return queryset


STATUS_CLASSES = ("2xx", "3xx", "4xx", "5xx")


class UserActivityListView(AdminListView):
    """API calls users made to services, as the services reported them. Newest first."""

    serializer_class = UserActivitySerializer

    def get_queryset(self):
        queryset = UserActivity.objects.select_related("user", "application")
        params = self.request.query_params
        errors = {}

        user_id = params.get("user", "").strip()
        if user_id:
            try:
                queryset = queryset.filter(sub=uuid.UUID(user_id))
            except ValueError:
                errors["user"] = "Must be a user id."
        email = params.get("email", "").strip()
        if email:
            queryset = queryset.filter(user__email__iexact=email)
        service = params.get("service", "").strip()
        if service:
            queryset = queryset.filter(client_id=service)
        method = params.get("method", "").strip().upper()
        if method:
            if method in HTTP_METHODS:
                queryset = queryset.filter(method=method)
            else:
                errors["method"] = f"Must be one of {', '.join(HTTP_METHODS)}."
        status_param = params.get("status", "").strip().lower()
        if status_param in STATUS_CLASSES:
            low = int(status_param[0]) * 100
            queryset = queryset.filter(status__gte=low, status__lt=low + 100)
        elif status_param.isdigit():
            queryset = queryset.filter(status=int(status_param))
        elif status_param:
            errors["status"] = "Must be a status code (e.g. 404) or a class: 2xx, 3xx, 4xx, 5xx."

        if errors:
            raise ValidationError(errors)
        return queryset
