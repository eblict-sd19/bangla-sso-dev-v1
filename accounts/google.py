"""
"Continue with Google": Google signs the user in, then they get a normal IdP session.

Authlib runs the OAuth part: state (login CSRF), PKCE, and checking Google's ID token
(signature, issuer, audience, expiry, nonce). This module decides which user that is.
"""
from functools import lru_cache

from authlib.integrations.django_client import OAuth
from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from clients.sessions import end_idp_sessions, end_sso_session

from .models import ExternalIdentity, User

GOOGLE_METADATA_URL = "https://accounts.google.com/.well-known/openid-configuration"

def google_client():
    """Authlib's Google client for the current settings (cached: it keeps Google's metadata and keys)."""
    return _google_client(settings.GOOGLE_CLIENT_ID, settings.GOOGLE_CLIENT_SECRET)


@lru_cache(maxsize=4)
def _google_client(client_id, client_secret):
    oauth = OAuth()
    return oauth.register(
        name="google",
        client_id=client_id,
        client_secret=client_secret,
        server_metadata_url=GOOGLE_METADATA_URL,
        client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"},
    )


def google_enabled():
    return bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET)


class GoogleSignInError(Exception):
    """Sign-in refused. `code` goes back to the login page as ?error=<code>."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def user_for_google_claims(claims):
    """
    Return the user for these (already verified) Google ID token claims:
    1. the user already linked to this Google account, else
    2. the user with the same email, now linked (Google must have verified the email), else
    3. a new user.
    """
    subject = claims.get("sub")
    email = User.objects.normalize_email(claims.get("email") or "")
    if not subject or not email:
        raise GoogleSignInError("google_no_email")
    if claims.get("email_verified") is not True:
        raise GoogleSignInError("google_email_unverified")

    with transaction.atomic():
        identity = (
            ExternalIdentity.objects.select_for_update().select_related("user")
            .filter(provider=ExternalIdentity.Provider.GOOGLE, subject=subject).first()
        )
        if identity is not None:
            user = identity.user
        else:
            user = User.objects.filter(email__iexact=email).first()
            if user is None:
                user = _create_user(email, claims)
            elif ExternalIdentity.objects.filter(user=user, provider=ExternalIdentity.Provider.GOOGLE).exists():
                # This email's account is already linked to a *different* Google account.
                raise GoogleSignInError("google_account_mismatch")
            else:
                _secure_unverified_account(user)
            identity = ExternalIdentity(user=user, provider=ExternalIdentity.Provider.GOOGLE, subject=subject)

        if not user.is_active:
            raise GoogleSignInError("account_disabled")

        identity.email = email
        identity.last_used_at = timezone.now()
        identity.save()

        if not user.email_verified and user.email.lower() == email.lower():
            user.email_verified = True  # Google has verified this address
            user.save(update_fields=["email_verified"])
    return user


def _create_user(email, claims):
    try:
        with transaction.atomic():
            return User.objects.create_user(
                email=email,
                password=None,  # unusable: this account signs in with Google
                first_name=(claims.get("given_name") or "")[:150],
                last_name=(claims.get("family_name") or "")[:150],
                email_verified=True,
            )
    except IntegrityError:  # someone registered the same email at the same moment
        return User.objects.get(email__iexact=email)


def _secure_unverified_account(user):
    """
    Linking Google to an account whose email was never verified: whoever set its password
    never proved they own this email, so that password and its sessions are removed.
    Stops someone pre-registering a victim's email and keeping access after the victim
    signs in with Google.
    """
    if user.email_verified:
        return
    user.set_unusable_password()
    user.save(update_fields=["password"])
    end_sso_session(user)
    end_idp_sessions(user)
