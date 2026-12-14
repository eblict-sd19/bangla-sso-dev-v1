import base64
import binascii
from urllib.parse import unquote_plus

from django.contrib.auth.hashers import check_password, identify_hasher
from django.contrib.auth.models import AnonymousUser
from django.utils.crypto import constant_time_compare
from oauth2_provider.models import get_application_model
from rest_framework import authentication, exceptions
from rest_framework.permissions import BasePermission


def _secret_matches(provided, stored):
    """Like django-oauth-toolkit: secrets are stored hashed, or in plain text if hashing was off."""
    try:
        identify_hasher(stored)
    except ValueError:
        return constant_time_compare(provided, stored)
    return check_password(provided, stored)


class ClientCredentialsAuthentication(authentication.BaseAuthentication):
    """
    A client service calling the SSO server to server: HTTP Basic with its client_id and
    client_secret, encoded as for the token endpoint (RFC 6749 2.3.1). Only confidential
    clients have a secret. request.user stays anonymous; request.auth is the Application.
    """

    def authenticate(self, request):
        header = authentication.get_authorization_header(request).split()
        if not header or header[0].lower() != b"basic":
            return None
        if len(header) != 2:
            raise exceptions.AuthenticationFailed("Invalid Basic header.")
        try:
            decoded = base64.b64decode(header[1], validate=True).decode("utf-8")
            client_id, secret = (unquote_plus(part) for part in decoded.split(":", 1))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            raise exceptions.AuthenticationFailed("Invalid Basic header.")

        Application = get_application_model()
        application = Application.objects.filter(client_id=client_id).first()
        if (
            application is None
            or application.client_type != Application.CLIENT_CONFIDENTIAL
            or not _secret_matches(secret, application.client_secret)
        ):
            raise exceptions.AuthenticationFailed("Invalid client credentials.")
        return AnonymousUser(), application

    def authenticate_header(self, request):
        return 'Basic realm="sso"'


class IsClientService(BasePermission):
    def has_permission(self, request, view):
        return isinstance(request.auth, get_application_model())
