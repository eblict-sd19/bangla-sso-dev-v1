"""
Access tokens as signed JWTs (RFC 9068, "JWT Profile for OAuth 2.0 Access Tokens").

Client apps' own APIs (resource servers) verify them locally against the public JWKS
(/o/.well-known/jwks.json), like ID tokens, without calling the SSO on every request.
How to check one: header typ "at+jwt" and alg RS256, signature, iss, aud (the app's
client_id), exp. The SSO still stores every access token (DOT keeps a checksum), so
/o/userinfo/, revocation and the dashboard's "signed in now" keep working.

Refresh tokens stay random strings: only the SSO ever reads them.
"""
import time
import uuid

from jwcrypto import jwt
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.utils import jwk_from_pem

ACCESS_TOKEN_TYPE = "at+jwt"


def jwt_access_token_generator(request, refresh_token=False):
    """oauthlib token generator: called with its request after the grant has been
    validated, so request.client (the Application), request.user, request.scopes and
    request.expires_in are set."""
    key = jwk_from_pem(oauth2_settings.OIDC_RSA_PRIVATE_KEY)
    client_id = request.client.client_id
    now = int(time.time())
    user = getattr(request, "user", None)
    claims = {
        "iss": oauth2_settings.OIDC_ISS_ENDPOINT,
        # A user's token is about the user; a client-credentials token is about the app.
        "sub": str(user.pk) if user is not None and user.pk is not None else client_id,
        "aud": client_id,
        "client_id": client_id,
        "scope": " ".join(request.scopes or []),
        "iat": now,
        "exp": now + int(request.expires_in),
        "jti": str(uuid.uuid4()),
    }
    header = {"alg": "RS256", "typ": ACCESS_TOKEN_TYPE, "kid": key.thumbprint()}
    token = jwt.JWT(header=header, claims=claims)
    token.make_signed_token(key)
    return token.serialize()
