"""
Tell client apps when a user's shared identity (email, name) changes on the SSO, so
copies they keep (e.g. Kagoj's user list) stay current without waiting for the
user's next sign-in.

Each app with a ClientUserUpdateConfig gets a POST to its user_update_uri with a
form field `user_update_token`: a JWT signed with the SSO's OIDC key (verify it
against /o/.well-known/jwks.json, like an ID token), header typ "user-update+jwt",
claims iss, aud (the app's client_id), iat, exp (2 minutes), jti, sub, events
{USER_UPDATED_EVENT: {}}, and the user's current email, email_verified, name,
given_name, family_name. An app that doesn't know the sub should still answer 2xx.
Delivery is at-least-once, from the same outbox worker as back-channel logout.
"""
import logging
import time
import uuid
from datetime import timedelta

import requests
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from jwcrypto import jwt
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.utils import jwk_from_pem

from .models import ClientUserUpdateConfig, UserUpdateDelivery

logger = logging.getLogger(__name__)

USER_UPDATED_EVENT = "urn:sso:event:user-updated"
USER_UPDATE_TOKEN_TYPE = "user-update+jwt"
USER_UPDATE_TOKEN_LIFETIME_SECONDS = 120
# User fields that client apps keep a copy of; a change to any of them is announced.
SHARED_FIELDS = ("email", "first_name", "last_name")


def make_user_update_token(application, user):
    key = jwk_from_pem(oauth2_settings.OIDC_RSA_PRIVATE_KEY)
    now = int(time.time())
    claims = {
        "iss": oauth2_settings.OIDC_ISS_ENDPOINT,
        "aud": application.client_id,
        "iat": now,
        "exp": now + USER_UPDATE_TOKEN_LIFETIME_SECONDS,
        "jti": str(uuid.uuid4()),
        "sub": str(user.pk),
        "events": {USER_UPDATED_EVENT: {}},
        "email": user.email,
        "email_verified": user.email_verified,
        "name": user.get_full_name(),
        "given_name": user.first_name,
        "family_name": user.last_name,
    }
    header = {"alg": "RS256", "typ": USER_UPDATE_TOKEN_TYPE, "kid": key.thumbprint()}
    token = jwt.JWT(header=header, claims=claims)
    token.make_signed_token(key)
    return token.serialize()


def enqueue_user_updates(user):
    """Queue one notification per configured app, unless one is already waiting (it will
    carry the latest values anyway, since tokens are built at send time). Returns the ids
    of the deliveries now pending for this user."""
    subject = str(user.pk)
    pending = UserUpdateDelivery.objects.filter(subject=subject, status=UserUpdateDelivery.Status.PENDING)
    waiting = set(pending.values_list("application_id", flat=True))
    UserUpdateDelivery.objects.bulk_create(
        UserUpdateDelivery(application_id=config.application_id, subject=subject)
        for config in ClientUserUpdateConfig.objects.exclude(application_id__in=waiting)
    )
    return list(pending.values_list("pk", flat=True))


def notify_user_updated(user):
    """
    Queue the notifications and try to send them right away, inside the request that
    changed the user: when the profile page then sends the user back to a service, that
    service already has the new values. Anything that fails stays queued for the worker.
    """
    deliver_pending_user_updates(ids=enqueue_user_updates(user))


def post_user_update_token(uri, token):
    """POST the token to the client. Returns None on success, or an error string."""
    try:
        response = requests.post(
            uri,
            data={"user_update_token": token},
            timeout=settings.BACKCHANNEL_LOGOUT_TIMEOUT_SECONDS,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        return f"{type(exc).__name__}: {exc}"
    if 200 <= response.status_code < 300:
        return None
    return f"HTTP {response.status_code}"


def _retry_delay(attempts):
    return timedelta(seconds=30 * 2 ** (attempts - 1))  # 30s, 1m, 2m, 4m, ...


def deliver_pending_user_updates(batch_size=50, ids=None):
    """Send due notifications (only those in `ids`, if given). Safe to run from several
    workers at once."""
    from accounts.models import User

    sent = 0
    with transaction.atomic():
        deliveries = list(
            UserUpdateDelivery.objects.select_for_update(skip_locked=True, of=("self",))
            .select_related("application")
            .filter(status=UserUpdateDelivery.Status.PENDING, next_attempt_at__lte=timezone.now(),
                    **({"pk__in": ids} if ids is not None else {}))
            .order_by("next_attempt_at")[:batch_size]
        )
        for delivery in deliveries:
            user = User.objects.filter(pk=delivery.subject).first()
            try:
                uri = delivery.application.user_update_config.user_update_uri
            except ClientUserUpdateConfig.DoesNotExist:
                uri = None
            if user is None or uri is None:  # user deleted, or config removed after queuing
                delivery.status = UserUpdateDelivery.Status.FAILED
                delivery.last_error = "User no longer exists." if user is None else "No user-update URI configured."
                delivery.save()
                continue
            error = post_user_update_token(uri, make_user_update_token(delivery.application, user))
            delivery.attempts += 1
            if error is None:
                delivery.status = UserUpdateDelivery.Status.DELIVERED
                delivery.delivered_at = timezone.now()
                delivery.last_error = ""
                sent += 1
            else:
                delivery.last_error = error
                if delivery.attempts >= settings.BACKCHANNEL_LOGOUT_MAX_ATTEMPTS:
                    delivery.status = UserUpdateDelivery.Status.FAILED
                    logger.error("User update to %s failed permanently: %s", uri, error)
                else:
                    delivery.next_attempt_at = timezone.now() + _retry_delay(delivery.attempts)
            delivery.save()
    return sent
