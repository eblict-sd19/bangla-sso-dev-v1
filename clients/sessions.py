from oauth2_provider.models import (
    get_access_token_model,
    get_application_model,
    get_id_token_model,
    get_refresh_token_model,
)

from .backchannel import enqueue_backchannel_logouts


def applications_signed_in(user):
    """Client apps that currently hold tokens for this user."""
    app_ids = set()
    for model, extra in (
        (get_access_token_model(), {}),
        (get_refresh_token_model(), {"revoked__isnull": True}),
        (get_id_token_model(), {}),
    ):
        app_ids.update(
            model.objects.filter(user=user, **extra).values_list("application_id", flat=True)
        )
    app_ids.discard(None)
    return get_application_model().objects.filter(pk__in=app_ids)


def revoke_oauth_tokens(user, application=None):
    """Revoke the user's refresh, access, and ID tokens: in one app, or in all apps if none given."""
    scope = {"user": user}
    if application is not None:
        scope["application"] = application
    for refresh_token in get_refresh_token_model().objects.filter(**scope, revoked__isnull=True):
        refresh_token.revoke()  # also revokes its access token
    for access_token in get_access_token_model().objects.filter(**scope):
        access_token.revoke()
    get_id_token_model().objects.filter(**scope).delete()


def end_sso_session(user):
    """Sign the user out of every client app: revoke tokens and notify apps' back-ends."""
    applications = list(applications_signed_in(user))
    revoke_oauth_tokens(user)
    enqueue_backchannel_logouts(user, applications)


def end_app_session(user, application):
    """Sign the user out of ONE client app; their sessions in other apps stay active."""
    revoke_oauth_tokens(user, application)
    enqueue_backchannel_logouts(user, [application])  # ends that app's sessions on other devices too


def end_idp_sessions(user):
    """
    Delete the user's IdP browser sessions, so they can't silently sign back in to apps.
    Scans active sessions (Django doesn't index sessions by user): fine for an admin action.
    """
    from django.contrib.sessions.models import Session
    from django.utils import timezone

    user_id = str(user.pk)
    for session in Session.objects.filter(expire_date__gt=timezone.now()).iterator():
        if session.get_decoded().get("_auth_user_id") == user_id:
            session.delete()
