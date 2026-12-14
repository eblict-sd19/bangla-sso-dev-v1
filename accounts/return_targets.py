"""
"Back to the service" links: a client app (e.g. Kagoj) sends the user to an SSO page
such as /profile with ?return_to=<a page of the app>, and the SSO sends them back
when they are done. Only URLs on a registered app's origin are accepted, so the SSO
can't be used to send people to arbitrary sites (an open redirect).
"""
from urllib.parse import urlsplit

from oauth2_provider.models import get_application_model


def _origin(url):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc or "@" in parts.netloc:
        return None
    return parts.scheme, parts.netloc.lower()


def application_for_return_url(url):
    """The registered app whose origin `url` is on (by its redirect or post-logout URIs), or None."""
    origin = _origin(url or "")
    if origin is None:
        return None
    for application in get_application_model().objects.all():
        registered = f"{application.redirect_uris} {application.post_logout_redirect_uris}".split()
        if any(_origin(uri) == origin for uri in registered):
            return application
    return None
