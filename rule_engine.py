"""
Rule-based engine that maps a LoginFeatures instance to a flow label.

Priority order (highest → lowest):
  1. Dedicated third-party-only flows (Keycloak, Auth0, Okta, SAML, OIDC)
  2. Passwordless / Magic Link
  3. OAuth-only (no password field at all)
  4. Native with extras (Google, Microsoft, CAPTCHA combinations)
  5. Pure native login
  6. No login form detected → Unknown
"""

from feature_extractor import LoginFeatures


# Canonical label constants
FLOW_NATIVE = "Native Login"
FLOW_NATIVE_GOOGLE = "Native + Google OAuth"
FLOW_NATIVE_MICROSOFT = "Native + Microsoft SSO"
FLOW_NATIVE_GOOGLE_MICROSOFT = "Native + Google + Microsoft"
FLOW_NATIVE_RECAPTCHA = "Native + reCAPTCHA"
FLOW_NATIVE_TURNSTILE = "Native + Cloudflare Turnstile"
FLOW_NATIVE_HCAPTCHA = "Native + hCaptcha"
FLOW_NATIVE_CAPTCHA_GOOGLE = "Native + Google OAuth + CAPTCHA"
FLOW_GOOGLE_ONLY = "Google OAuth Only"
FLOW_MICROSOFT_ONLY = "Microsoft SSO Only"
FLOW_KEYCLOAK = "Keycloak"
FLOW_AUTH0 = "Auth0"
FLOW_OKTA = "Okta"
FLOW_SAML = "SAML"
FLOW_OIDC = "OpenID Connect"
FLOW_PASSWORDLESS = "Passwordless"
FLOW_MAGIC_LINK = "Magic Link"
FLOW_UNKNOWN = "Unknown"
FLOW_NO_LOGIN_PAGE = "No Login Page"


def classify(f: LoginFeatures) -> str:
    """Return a human-readable flow label for the given feature set."""

    # Page could not be fetched or was skipped → can't classify
    if f.fetch_status in ("error", "skipped"):
        return FLOW_NO_LOGIN_PAGE

    # Dedicated identity provider flows (check before native, because these
    # providers sometimes embed a password field in their own pages)
    if f.has_keycloak:
        return FLOW_KEYCLOAK

    if f.has_auth0:
        return FLOW_AUTH0

    if f.has_okta:
        return FLOW_OKTA

    if f.has_saml and not f.has_password_field:
        return FLOW_SAML

    if f.has_oidc and not f.has_password_field:
        return FLOW_OIDC

    # Passwordless / Magic Link (no password field)
    if f.has_magic_link:
        return FLOW_MAGIC_LINK

    if f.has_passwordless and not f.has_password_field:
        return FLOW_PASSWORDLESS

    # OAuth-only: SSO buttons present but no password field found
    if f.has_google_oauth and f.has_microsoft_sso and not f.has_password_field:
        return FLOW_NATIVE_GOOGLE_MICROSOFT  # hybrid without native PW

    if f.has_google_oauth and not f.has_password_field and not f.has_microsoft_sso:
        return FLOW_GOOGLE_ONLY

    if f.has_microsoft_sso and not f.has_password_field and not f.has_google_oauth:
        return FLOW_MICROSOFT_ONLY

    # From here on a password field must be present for a "native" login
    if f.has_password_field:
        has_captcha = f.has_recaptcha or f.has_turnstile or f.has_hcaptcha

        # Determine CAPTCHA type for labelling
        captcha_label = ""
        if f.has_recaptcha:
            captcha_label = "reCAPTCHA"
        elif f.has_turnstile:
            captcha_label = "Cloudflare Turnstile"
        elif f.has_hcaptcha:
            captcha_label = "hCaptcha"

        # Native + Google + CAPTCHA
        if f.has_google_oauth and f.has_microsoft_sso:
            return FLOW_NATIVE_GOOGLE_MICROSOFT

        if f.has_google_oauth and has_captcha:
            return FLOW_NATIVE_CAPTCHA_GOOGLE

        if f.has_google_oauth:
            return FLOW_NATIVE_GOOGLE

        if f.has_microsoft_sso:
            return FLOW_NATIVE_MICROSOFT

        # Native + specific CAPTCHA
        if f.has_recaptcha:
            return FLOW_NATIVE_RECAPTCHA
        if f.has_turnstile:
            return FLOW_NATIVE_TURNSTILE
        if f.has_hcaptcha:
            return FLOW_NATIVE_HCAPTCHA

        # Plain native
        return FLOW_NATIVE

    # No password field and none of the above matched
    return FLOW_UNKNOWN
