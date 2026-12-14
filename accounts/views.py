from django.conf import settings
import logging
from urllib.parse import urlencode

import requests
from authlib.common.errors import AuthlibBaseError
from joserfc.errors import JoseError
from django.contrib.auth import login, logout
from django.contrib.auth.tokens import default_token_generator
from django.core import signing
from django.core.exceptions import ValidationError
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.db import IntegrityError, transaction
from django.utils.decorators import method_decorator
from django.utils.http import url_has_allowed_host_and_scheme, urlsafe_base64_decode
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from rest_framework import status
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView
from clients.sessions import end_sso_session



from .emails import send_account_exists_email, send_password_reset_email, send_verification_email
from .forms import EmailAuthenticationForm
from .google import GoogleSignInError, google_client, google_enabled, user_for_google_claims
from .login_services import record_login_service
from .return_targets import application_for_return_url
from .models import User
from .pictures import MAX_UPLOAD_BYTES, PICTURE_FIELDS, PictureError, clear_picture, set_picture
from .serializers import (
    EmailSerializer,
    EmailVerificationSerializer,
    PasswordResetConfirmSerializer,
    ProfileUpdateSerializer,
    RegisterSerializer,
    UserSerializer,
    password_errors,
)
from .services import unlock_user
from .tokens import read_email_verification_token


DEFAULT_REDIRECT = "/"
logger = logging.getLogger(__name__)


def safe_redirect_target(request, target):
    """Only allow redirects back to this same site; anything else falls back to '/'."""
    if target and url_has_allowed_host_and_scheme(
        target,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return target
    return DEFAULT_REDIRECT


@method_decorator([ensure_csrf_cookie, never_cache], name="dispatch")
class CsrfTokenView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        return Response(status=status.HTTP_204_NO_CONTENT)


def sign_in(django_request, user, method, next_url=None, backend=None):
    """Log the user in and remember how, and for which service (shown in the admin dashboard)."""
    user.last_login_method = method
    user.save(update_fields=["last_login_method"])
    login(django_request, user, backend=backend)
    record_login_service(django_request, next_url)


@method_decorator([csrf_protect, never_cache], name="dispatch")
class LoginView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        # Pass Django's own HttpRequest: axes flags lockouts on it,
        # and AxesMiddleware reads those flags from that same object.
        django_request = request._request

        form = EmailAuthenticationForm(
            django_request,
            data={
                "username": request.data.get("email", ""),
                "password": request.data.get("password", ""),
            },
        )
        if not form.is_valid():
            errors = form.errors.get_json_data()
            if "username" in errors:
                errors["email"] = errors.pop("username")
            return Response({"errors": errors}, status=status.HTTP_400_BAD_REQUEST)

        user = form.get_user()
        redirect_to = safe_redirect_target(request, request.data.get("next"))
        sign_in(django_request, user, User.LoginMethod.PASSWORD, next_url=redirect_to)
        return Response({
            "user": UserSerializer(user).data,
            "redirect_to": redirect_to,
        })


class LogoutView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        if request.user.is_authenticated:
            end_sso_session(request.user)
        logout(request._request)
        return Response(status=status.HTTP_204_NO_CONTENT)


@method_decorator(never_cache, name="dispatch")
class MeView(APIView):
    def get(self, request):
        return Response(UserSerializer(request.user).data)

    def patch(self, request):
        """Edit your own name, phone number and address."""
        serializer = ProfileUpdateSerializer(request.user, data=request.data, partial=True)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        serializer.save()
        return Response(UserSerializer(request.user).data)


class ReturnTargetView(APIView):
    """?url=<a client app page>: {"url", "service_name"} if it is on a registered app's origin,
    else 400. The profile page uses it before offering "Back to <service>"."""

    def get(self, request):
        url = request.query_params.get("url", "")
        application = application_for_return_url(url)
        if application is None:
            return Response({"detail": "Not a page of a registered service.", "code": "invalid_return_url"},
                            status=status.HTTP_400_BAD_REQUEST)
        return Response({"url": url, "service_name": application.name})


@method_decorator(never_cache, name="dispatch")
class MePictureView(APIView):
    """Upload (PUT, multipart field "picture") or remove (DELETE) your profile picture."""

    parser_classes = [MultiPartParser]

    def put(self, request):
        upload = request.FILES.get("picture")
        if upload is None:
            return Response({"errors": {"picture": ["Choose an image to upload."]}}, status=status.HTTP_400_BAD_REQUEST)
        if upload.size > MAX_UPLOAD_BYTES:
            return Response({"errors": {"picture": ["The picture must be 5 MB or smaller."]}}, status=status.HTTP_400_BAD_REQUEST)
        try:
            set_picture(request.user, upload.read())
        except PictureError as exc:
            return Response({"errors": {"picture": [str(exc)]}}, status=status.HTTP_400_BAD_REQUEST)
        request.user.save(update_fields=PICTURE_FIELDS)
        return Response(UserSerializer(request.user).data)

    def delete(self, request):
        clear_picture(request.user)
        request.user.save(update_fields=PICTURE_FIELDS)
        return Response(UserSerializer(request.user).data)


class PictureView(APIView):
    """Public profile picture, as linked from the OIDC "picture" claim."""

    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request, key):
        user = User.objects.filter(picture_key=key).only("picture", "picture_content_type").first()
        if user is None or not user.picture:
            return HttpResponse(status=status.HTTP_404_NOT_FOUND)
        response = HttpResponse(bytes(user.picture), content_type=user.picture_content_type)
        # The key changes with every upload, so the bytes behind a URL never change.
        response["Cache-Control"] = "public, max-age=31536000, immutable"
        response["Content-Disposition"] = "inline"
        response["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return response


# --- Registration, email verification, password reset ---

EMAIL_SENT_RESPONSE = {
    "detail": "If the details are valid, we've sent an email with the next steps.",
}
ACCOUNT_READY_RESPONSE = {
    "detail": "If the details are valid, your account is ready. You can now sign in.",
}
INVALID_LINK_RESPONSE = {
    "detail": "This link is invalid or has expired.",
    "code": "invalid_token",
}


@method_decorator([csrf_protect, never_cache], name="dispatch")
class PublicAuthView(APIView):
    """Base for anonymous, rate-limited, CSRF-protected auth endpoints."""

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]


class RegisterView(PublicAuthView):
    throttle_scope = "auth-email"

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        data = serializer.validated_data

        existing = User.objects.filter(email__iexact=data["email"]).first()
        if existing is not None:
            send_account_exists_email(existing)
        else:
            try:
                with transaction.atomic():
                    user = User.objects.create_user(
                        email=data["email"],
                        password=data["password"],
                        first_name=data["first_name"],
                        last_name=data["last_name"],
                    )
            except IntegrityError:
                pass  # lost a race with a concurrent sign-up for the same email
            else:
                if settings.EMAIL_VERIFICATION_REQUIRED:
                    send_verification_email(user)

        # Same response whether or not the email was already registered.
        body = EMAIL_SENT_RESPONSE if settings.EMAIL_VERIFICATION_REQUIRED else ACCOUNT_READY_RESPONSE
        return Response(body, status=status.HTTP_202_ACCEPTED)


class VerifyEmailView(PublicAuthView):
    throttle_scope = "auth-token"

    def post(self, request):
        serializer = EmailVerificationSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        try:
            uid, email = read_email_verification_token(serializer.validated_data["token"])
        except signing.BadSignature:  # includes SignatureExpired
            return Response(INVALID_LINK_RESPONSE, status=status.HTTP_400_BAD_REQUEST)

        user = User.objects.filter(pk=uid, email=email, is_active=True).first()
        if user is None:
            return Response(INVALID_LINK_RESPONSE, status=status.HTTP_400_BAD_REQUEST)

        if not user.email_verified:
            user.email_verified = True
            user.save(update_fields=["email_verified"])
        return Response({"detail": "Your email address has been verified."})


class ResendVerificationView(PublicAuthView):
    throttle_scope = "auth-email"

    def post(self, request):
        serializer = EmailSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        user = User.objects.filter(
            email__iexact=serializer.validated_data["email"], is_active=True, email_verified=False
        ).first()
        if user is not None:
            send_verification_email(user)
        return Response(EMAIL_SENT_RESPONSE, status=status.HTTP_202_ACCEPTED)


class PasswordResetRequestView(PublicAuthView):
    throttle_scope = "auth-email"

    def post(self, request):
        serializer = EmailSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        user = User.objects.filter(email__iexact=serializer.validated_data["email"], is_active=True).first()
        if user is not None and user.has_usable_password():
            send_password_reset_email(user)
        return Response(EMAIL_SENT_RESPONSE, status=status.HTTP_202_ACCEPTED)


def _user_from_uidb64(uidb64):
    try:
        uid = urlsafe_base64_decode(uidb64).decode()
        return User.objects.get(pk=uid, is_active=True)
    except (TypeError, ValueError, OverflowError, ValidationError, User.DoesNotExist):
        return None


class PasswordResetConfirmView(PublicAuthView):
    throttle_scope = "auth-token"

    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"errors": serializer.errors}, status=status.HTTP_400_BAD_REQUEST)
        data = serializer.validated_data

        user = _user_from_uidb64(data["uid"])
        if user is None or not default_token_generator.check_token(user, data["token"]):
            return Response(INVALID_LINK_RESPONSE, status=status.HTTP_400_BAD_REQUEST)

        errors = password_errors(data["new_password"], user)
        if errors:
            return Response({"errors": {"new_password": errors}}, status=status.HTTP_400_BAD_REQUEST)

        user.set_password(data["new_password"])
        user.email_verified = True  # the reset link proved they control this inbox
        user.save(update_fields=["password", "email_verified"])

        end_sso_session(user)  # sign out of every client app
        unlock_user(user)          # clear brute-force lockout
        return Response({"detail": "Your password has been reset. You can now sign in."})


# --- Continue with Google ---

GOOGLE_NEXT_SESSION_KEY = "google_login_next"


def google_login_error(code, next_url):
    """Back to the login page with ?error=<code> (and where the user was going)."""
    params = {"error": code}
    if next_url and next_url != DEFAULT_REDIRECT:
        params["next"] = next_url
    return HttpResponseRedirect(f"{settings.LOGIN_URL}?{urlencode(params)}")


@method_decorator(never_cache, name="dispatch")
class GoogleLoginView(APIView):
    """Start "Continue with Google": the browser navigates here (a link, not fetch)."""

    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        if not google_enabled():
            return JsonResponse({"detail": "Google sign-in is not configured.", "code": "google_disabled"}, status=404)
        django_request = request._request
        django_request.session[GOOGLE_NEXT_SESSION_KEY] = safe_redirect_target(request, request.query_params.get("next"))
        # Authlib keeps state, nonce and the PKCE verifier in the session for the callback.
        return google_client().authorize_redirect(django_request, settings.GOOGLE_REDIRECT_URI, prompt="select_account")


@method_decorator(never_cache, name="dispatch")
class GoogleCallbackView(APIView):
    """Google sends the browser back here. Sign the user in, then continue to `next`."""

    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        if not google_enabled():
            return JsonResponse({"detail": "Google sign-in is not configured.", "code": "google_disabled"}, status=404)
        django_request = request._request
        next_url = django_request.session.pop(GOOGLE_NEXT_SESSION_KEY, DEFAULT_REDIRECT)

        if request.query_params.get("error") == "access_denied":
            return google_login_error("google_cancelled", next_url)  # user pressed Cancel at Google
        try:
            # Checks state, exchanges the code (with PKCE), verifies the ID token.
            token = google_client().authorize_access_token(django_request)
        except (AuthlibBaseError, JoseError, requests.RequestException, ValueError, KeyError):
            logger.warning("Google sign-in failed", exc_info=True)
            return google_login_error("google_failed", next_url)

        claims = token.get("userinfo")
        if not claims:
            return google_login_error("google_failed", next_url)
        try:
            user = user_for_google_claims(claims)
        except GoogleSignInError as error:
            return google_login_error(error.code, next_url)

        sign_in(
            django_request, user, User.LoginMethod.GOOGLE,
            next_url=next_url, backend="django.contrib.auth.backends.ModelBackend",
        )
        return HttpResponseRedirect(next_url)
