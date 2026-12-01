from urllib.parse import urlencode

from django.conf import settings
from django.http import HttpResponseRedirect, JsonResponse
from oauthlib.common import add_params_to_uri
from oauth2_provider.exceptions import InvalidOIDCClientError
from oauth2_provider.http import OAuth2ResponseRedirect
from oauth2_provider.models import get_application_model
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.views import RPInitiatedLogoutView

from .sessions import applications_signed_in, end_app_session, end_sso_session

# Clients add ?logout_scope=global to /o/logout/ for "Log out of all apps".
LOGOUT_SCOPE_PARAM = "logout_scope"
GLOBAL_LOGOUT = "global"


class SSOLogoutView(RPInitiatedLogoutView):
    """
    OIDC RP-Initiated Logout that:
    - by default signs the user out of the requesting app only. The IdP session
      stays while they are still signed in to another app (so signing in again is
      seamless) and ends when they leave their last app;
    - signs the user out of every app when the client sends logout_scope=global;
    - asks for confirmation in the Next.js frontend instead of a Django template;
    - returns JSON errors instead of rendering HTML.
    """

    def get_request_application(self, id_token, client_id):
        if client_id:
            try:
                return get_application_model().objects.get(client_id=client_id)
            except get_application_model().DoesNotExist:
                raise InvalidOIDCClientError()  # DOT would crash with a 500 here
        return super().get_request_application(id_token, client_id)

    def do_logout(self, application=None, post_logout_redirect_uri=None, state=None, token_user=None):
        user = token_user or self.request.user
        if not user.is_authenticated:
            return super().do_logout(application, post_logout_redirect_uri, state, token_user)

        if application is None or self.wants_global_logout():
            end_sso_session(user)  # no app identified, or user chose "log out of all apps"
            return super().do_logout(application, post_logout_redirect_uri, state, token_user)

        end_app_session(user, application)
        if self.request.user == user and applications_signed_in(user).exists():
            # Still signed in to another app: keep the IdP session (local logout).
            return self.redirect_after_logout(application, post_logout_redirect_uri, state)
        # Last app (or a different browser session): end the IdP session too.
        return super().do_logout(application, post_logout_redirect_uri, state, token_user)

    def redirect_after_logout(self, application, post_logout_redirect_uri, state):
        """Same redirect DOT sends after logout, without ending the IdP session."""
        if not post_logout_redirect_uri:
            return OAuth2ResponseRedirect(
                self.request.build_absolute_uri("/"), oauth2_settings.ALLOWED_REDIRECT_URI_SCHEMES
            )
        if state:
            post_logout_redirect_uri = add_params_to_uri(post_logout_redirect_uri, [("state", state)])
        return OAuth2ResponseRedirect(post_logout_redirect_uri, application.get_allowed_schemes())

    def wants_global_logout(self):
        value = self.request.POST.get(LOGOUT_SCOPE_PARAM) or self.request.GET.get(LOGOUT_SCOPE_PARAM)
        return value == GLOBAL_LOGOUT

    def render_to_response(self, context, **response_kwargs):
        # DOT only renders a template to ask "Do you want to log out?".
        # Send the user to the frontend's confirmation page instead; it POSTs back here.
        params = {key: value for key, value in self.oidc_data.items() if value}
        if self.wants_global_logout():
            params[LOGOUT_SCOPE_PARAM] = GLOBAL_LOGOUT  # keep the choice through the confirm page
        query = f"?{urlencode(params)}" if params else ""
        return HttpResponseRedirect(f"{settings.FRONTEND_URL}/logout/confirm{query}")

    def error_response(self, error):
        return JsonResponse(
            {"error": error.error, "error_description": error.description},
            status=error.status_code,
        )

    def form_invalid(self, form):
        return JsonResponse(
            {"error": "invalid_request", "error_description": "Invalid logout request."},
            status=400,
        )
