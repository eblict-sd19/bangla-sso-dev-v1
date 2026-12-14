"""Record which service each login was for (shown in the admin dashboard's login activity)."""
from urllib.parse import parse_qs, urlparse

from axes.helpers import get_client_session_hash
from axes.models import AccessLog
from oauth2_provider.models import get_application_model

from .models import LoginService

AUTHORIZE_PATH = "/o/authorize/"


def application_for_next(next_url):
    """The registered app a login's `next` URL leads to (/o/authorize/?client_id=...), or None."""
    if not next_url:
        return None
    url = urlparse(next_url)
    if url.path.rstrip("/") != AUTHORIZE_PATH.rstrip("/"):
        return None
    client_id = (parse_qs(url.query).get("client_id") or [""])[0]
    if not client_id:
        return None
    return get_application_model().objects.filter(client_id=client_id).first()


def record_login_service(request, next_url):
    """
    Call right after login(). axes has just written this login's AccessLog row (in the
    user_logged_in signal, inside login()): attach the service to that row.
    """
    access_log = (
        AccessLog.objects.filter(session_hash=get_client_session_hash(request))
        .order_by("-attempt_time", "-pk").first()
    )
    if access_log is None:
        return
    application = application_for_next(next_url)
    LoginService.objects.create(
        access_log=access_log,
        application=application,
        client_id=application.client_id if application else "",
        service_name=application.name if application else "",
    )
