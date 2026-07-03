import logging
import re
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse, urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

logger = logging.getLogger(__name__)

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}


@dataclass
class LoginFeatures:
    """Raw features extracted from a login page HTML."""
    registered_domain: str
    login_url: str
    fetch_status: str          # "ok", "error", "skipped"

    # Form structure
    has_login_form: bool
    input_count: int
    has_email_field: bool
    has_username_field: bool
    has_password_field: bool
    has_login_button: bool

    # OAuth / SSO buttons / scripts
    has_google_oauth: bool
    has_microsoft_sso: bool
    has_keycloak: bool
    has_auth0: bool
    has_okta: bool
    has_saml: bool
    has_oidc: bool             # OpenID Connect

    # Passwordless patterns
    has_magic_link: bool
    has_passwordless: bool

    # CAPTCHA
    has_recaptcha: bool
    has_turnstile: bool        # Cloudflare Turnstile
    has_hcaptcha: bool

    # Raw hint for unknown patterns
    raw_hints: str


def create_session(retries: int = 1, timeout: float = 8.0) -> requests.Session:
    session = requests.Session()
    session.headers.update(HEADERS)
    retry_strategy = Retry(
        total=retries,
        backoff_factor=0.5,
        status_forcelist=[500, 502, 503, 504],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _has_input(html_lower: str, *patterns: str) -> bool:
    """Return True if any pattern appears inside an <input …> tag."""
    for m in re.finditer(r"<input[^>]*>", html_lower):
        tag = m.group(0)
        if any(p in tag for p in patterns):
            return True
    return False


def _count_inputs(html_lower: str) -> int:
    return len(re.findall(r"<input[^>]*/?>", html_lower))


def _has_button(html_lower: str, *keywords: str) -> bool:
    """Return True if any <button> or input[type=submit] contains a keyword."""
    # <button> tags
    for m in re.finditer(r"<button[^>]*>(.*?)</button>", html_lower, re.DOTALL):
        text = m.group(0)
        if any(k in text for k in keywords):
            return True
    # input[type=submit/button]
    for m in re.finditer(r"<input[^>]*type=['\"](?:submit|button)['\"][^>]*>", html_lower):
        tag = m.group(0)
        if any(k in tag for k in keywords):
            return True
    return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_features(
    registered_domain: str,
    login_url: Optional[str],
    session: requests.Session,
    timeout: float = 8.0,
) -> LoginFeatures:
    """Fetch the login page and extract authentication feature signals."""

    empty = LoginFeatures(
        registered_domain=registered_domain,
        login_url=login_url or "",
        fetch_status="skipped",
        has_login_form=False,
        input_count=0,
        has_email_field=False,
        has_username_field=False,
        has_password_field=False,
        has_login_button=False,
        has_google_oauth=False,
        has_microsoft_sso=False,
        has_keycloak=False,
        has_auth0=False,
        has_okta=False,
        has_saml=False,
        has_oidc=False,
        has_magic_link=False,
        has_passwordless=False,
        has_recaptcha=False,
        has_turnstile=False,
        has_hcaptcha=False,
        raw_hints="",
    )

    if not login_url or str(login_url).strip() in ("", "nan", "NaN"):
        return empty

    url = str(login_url).strip()

    # --- Fetch page ---
    html = ""
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True)
        html = resp.text
    except Exception as exc:
        logger.debug(f"[{registered_domain}] fetch error ({url}): {exc}")
        empty.fetch_status = "error"
        return empty

    hl = html.lower()

    # --- Form detection ---
    # Look for <form> elements that contain a password field (reliable login form signal)
    forms = re.findall(r"<form[^>]*>.*?</form>", html, re.DOTALL | re.IGNORECASE)
    login_form_found = False
    form_html = ""
    for form in forms:
        if 'password' in form.lower():
            login_form_found = True
            form_html = form.lower()
            break

    # Use full page if no form tag wraps the inputs (some SPAs render outside <form>)
    search_ctx = form_html if form_html else hl

    # --- Field detection ---
    has_email = _has_input(search_ctx, 'type="email"', "type='email'", 'name="email"', "name='email'")
    has_username = _has_input(
        search_ctx,
        'name="username"', "name='username'",
        'name="user"', "name='user'",
        'name="login"', "name='login'",
        'name="userid"', "name='userid'",
        'name="account"', "name='account'",
        'id="username"', "id='username'",
    )
    has_password = _has_input(
        search_ctx,
        'type="password"', "type='password'",
        'name="password"', "name='password'",
        'name="pass"', "name='pass'",
    )

    input_count = _count_inputs(hl)

    # Login button
    login_button_kws = ["login", "sign in", "masuk", "log in", "submit", "continue"]
    has_login_btn = _has_button(hl, *login_button_kws)

    # --- OAuth / SSO signals ---
    has_google = any(k in hl for k in [
        "accounts.google.com", "google-signin", "google_client_id",
        "gsi/client", "g_id_signin", "sign in with google", "login with google",
        "oauth2/auth", "googleapis.com",
    ])
    has_microsoft = any(k in hl for k in [
        "microsoftonline.com", "login.microsoft.com", "ms-login",
        "sign in with microsoft", "login with microsoft",
        "azure-ad", "msal", "adal.js",
    ])
    has_keycloak = any(k in hl for k in [
        "keycloak", "kc-form-login", "/realms/", "keycloak.js",
    ])
    has_auth0 = any(k in hl for k in [
        "auth0", "auth0.com", "lock.auth0", "cdn.auth0.com",
    ])
    has_okta = any(k in hl for k in [
        "okta", "okta.com", "oktacdn.com", "okta-signin-widget",
    ])
    has_saml = any(k in hl for k in [
        "saml", "samlrequest", "samlresponse", "sso/saml", "/saml2/",
    ])
    has_oidc = any(k in hl for k in [
        "openid", "oidc", "openid-connect", ".well-known/openid",
        "id_token", "openidconnect",
    ])

    # --- Passwordless / Magic Link ---
    has_magic = any(k in hl for k in [
        "magic link", "magic-link", "passwordless", "send me a link",
        "kirim tautan", "link masuk",
    ])
    has_pwless = any(k in hl for k in [
        "passwordless", "no password", "tanpa kata sandi",
    ]) or has_magic

    # --- CAPTCHA ---
    has_recap = any(k in hl for k in [
        "g-recaptcha", "recaptcha/api.js", "recaptcha/enterprise.js",
        "grecaptcha", "data-sitekey",
    ])
    has_turnstile = any(k in hl for k in [
        "cf-turnstile", "challenges.cloudflare.com/turnstile",
        "turnstile/v0",
    ])
    has_hcap = any(k in hl for k in [
        "h-captcha", "hcaptcha.com", "hcaptcha",
    ])

    # --- Raw hints (keywords found for unknown pattern analysis) ---
    hint_candidates = {
        "google": has_google, "microsoft": has_microsoft,
        "keycloak": has_keycloak, "auth0": has_auth0,
        "okta": has_okta, "saml": has_saml, "oidc": has_oidc,
        "magic_link": has_magic, "passwordless": has_pwless,
        "recaptcha": has_recap, "turnstile": has_turnstile, "hcaptcha": has_hcap,
    }
    raw_hints = ",".join(k for k, v in hint_candidates.items() if v)

    return LoginFeatures(
        registered_domain=registered_domain,
        login_url=url,
        fetch_status="ok",
        has_login_form=login_form_found,
        input_count=input_count,
        has_email_field=has_email,
        has_username_field=has_username,
        has_password_field=has_password,
        has_login_button=has_login_btn,
        has_google_oauth=has_google,
        has_microsoft_sso=has_microsoft,
        has_keycloak=has_keycloak,
        has_auth0=has_auth0,
        has_okta=has_okta,
        has_saml=has_saml,
        has_oidc=has_oidc,
        has_magic_link=has_magic,
        has_passwordless=has_pwless,
        has_recaptcha=has_recap,
        has_turnstile=has_turnstile,
        has_hcaptcha=has_hcap,
        raw_hints=raw_hints,
    )
