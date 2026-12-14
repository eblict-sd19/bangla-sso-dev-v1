from oauth2_provider.oauth2_validators import OAuth2Validator


class IdPOAuth2Validator(OAuth2Validator):
    """Adds standard OIDC claims about the user to ID tokens and /userinfo."""

    def get_additional_claims(self, request):
        user = request.user
        claims = {
            "email": user.email,
            "email_verified": user.email_verified,
            "given_name": user.first_name,
            "family_name": user.last_name,
            "name": user.get_full_name(),
        }
        # Only claims that have a value; each is sent only when its scope was
        # granted (picture: "profile", phone_number: "phone", address: "address").
        if user.picture_url:
            claims["picture"] = user.picture_url
        if user.phone_number:
            claims["phone_number"] = user.phone_number
        if user.address:
            claims["address"] = {"formatted": user.address}
        return claims
