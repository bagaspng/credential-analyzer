import logging
import re
import time
from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any, List
import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

logger = logging.getLogger(__name__)

# Common headers to mimic a real browser request
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}

@dataclass
class DomainIntelligence:
    # GENERAL
    registered_domain: str
    hostname: str
    analyzed_url: str
    http_status: str
    https_redirect: bool
    final_url: str
    response_time: Optional[float]
    
    # SERVER
    server_header: str
    x_powered_by: str
    cdn: str
    reverse_proxy: str
    hsts: bool
    
    # TECHNOLOGY FINGERPRINT
    web_server: str
    framework: str
    cms: str
    programming_language: str
    javascript_framework: str
    waf: str
    
    # LOGIN DISCOVERY
    has_login_page: bool
    login_url_guess: str
    has_login_form: bool
    input_fields_count: int
    has_email_field: bool
    has_username_field: bool
    has_password_field: bool
    
    # SECURITY FEATURE
    has_captcha: bool
    has_sso: bool
    security_cookies: str
    security_headers: str


def create_session(retries: int = 1, timeout: float = 5.0) -> requests.Session:
    """
    Creates a requests Session with retry logic and adapters.
    """
    session = requests.Session()
    session.headers.update(HEADERS)
    
    retry_strategy = Retry(
        total=retries,
        backoff_factor=1,
        status_forcelist=[500, 502, 503, 504],
        raise_on_status=False
    )
    
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def analyze_domain(
    registered_domain: str, 
    session: requests.Session, 
    timeout: float = 5.0
) -> DomainIntelligence:
    """
    Performs fingerprinting and intelligence gathering on a given domain.
    Attempts HTTPS first, then falls back to HTTP.
    """
    # Initialize default/empty values
    intel = DomainIntelligence(
        registered_domain=registered_domain,
        hostname=registered_domain,
        analyzed_url=f"https://{registered_domain}",
        http_status="Error/Down",
        https_redirect=False,
        final_url="",
        response_time=None,
        server_header="",
        x_powered_by="",
        cdn="",
        reverse_proxy="",
        hsts=False,
        web_server="",
        framework="",
        cms="",
        programming_language="",
        javascript_framework="",
        waf="",
        has_login_page=False,
        login_url_guess="",
        has_login_form=False,
        input_fields_count=0,
        has_email_field=False,
        has_username_field=False,
        has_password_field=False,
        has_captcha=False,
        has_sso=False,
        security_cookies="",
        security_headers=""
    )
    
    start_url = f"https://{registered_domain}"
    response = None
    elapsed = 0.0
    
    try:
        # Try HTTPS first
        start_time = time.time()
        response = session.get(start_url, timeout=timeout, allow_redirects=True)
        elapsed = time.time() - start_time
    except requests.RequestException as e:
        # Fallback to HTTP
        http_url = f"http://{registered_domain}"
        try:
            start_time = time.time()
            response = session.get(http_url, timeout=timeout, allow_redirects=True)
            elapsed = time.time() - start_time
            intel.analyzed_url = http_url
        except requests.RequestException:
            # Both failed
            return intel

    if response is None:
        return intel

    # Populate basic request details
    intel.http_status = str(response.status_code)
    intel.final_url = response.url
    intel.response_time = round(elapsed, 3)
    
    # Check for HTTPS Redirect
    # If final URL is HTTPS but start URL or analyzed URL was HTTP
    if response.url.startswith("https://") and intel.analyzed_url.startswith("http://"):
        intel.https_redirect = True
    elif len(response.history) > 0:
        # Check redirect history for protocol changes
        for h in response.history:
            if h.url.startswith("http://") and any(r.url.startswith("https://") for r in response.history[response.history.index(h):] + [response]):
                intel.https_redirect = True
                break

    # Extract hostname
    try:
        from urllib.parse import urlparse
        parsed_final = urlparse(response.url)
        intel.hostname = parsed_final.hostname or registered_domain
    except Exception:
        intel.hostname = registered_domain

    headers = response.headers
    html = response.text
    html_lower = html.lower()
    
    # --- Headers Fingerprinting ---
    intel.server_header = headers.get("Server", "")
    intel.x_powered_by = headers.get("X-Powered-By", "")
    
    # HSTS Check
    if "Strict-Transport-Security" in headers:
        intel.hsts = True
    
    # CDN Detection
    cdns = []
    if "cf-ray" in headers or "cloudflare" in intel.server_header.lower():
        cdns.append("Cloudflare")
    if "x-akamai-transformed" in headers or "akamaighost" in intel.server_header.lower():
        cdns.append("Akamai")
    if "x-fastly-request-id" in headers or "fastly" in headers:
        cdns.append("Fastly")
    if "via" in headers and "cloudfront" in headers.get("Via", "").lower():
        cdns.append("CloudFront")
    if "x-sucuri-id" in headers or "sucuri" in intel.server_header.lower():
        cdns.append("Sucuri")
    intel.cdn = ", ".join(cdns) if cdns else ""

    # WAF Detection
    wafs = []
    if "cf-mitigated" in headers or "cf-ray" in headers:
        wafs.append("Cloudflare WAF")
    if "x-sucuri-id" in headers:
        wafs.append("Sucuri Firewall")
    if "x-iinfo" in headers or "imperva" in intel.server_header.lower():
        wafs.append("Imperva WAF")
    if "mod_security" in intel.server_header.lower() or "modsecurity" in intel.server_header.lower():
        wafs.append("ModSecurity")
    intel.waf = ", ".join(wafs) if wafs else ""

    # Reverse Proxy
    proxies = []
    if "via" in headers:
        proxies.append(headers.get("Via", ""))
    if "x-forwarded-for" in headers:
        proxies.append("X-Forwarded-For detected")
    intel.reverse_proxy = ", ".join(proxies) if proxies else ""

    # Web Server
    # Extract from Server header
    if intel.server_header:
        server_lower = intel.server_header.lower()
        if "nginx" in server_lower:
            intel.web_server = "Nginx"
        elif "apache" in server_lower:
            intel.web_server = "Apache"
        elif "iis" in server_lower or "microsoft-iis" in server_lower:
            intel.web_server = "IIS"
        elif "litespeed" in server_lower:
            intel.web_server = "LiteSpeed"
        elif "gunicorn" in server_lower:
            intel.web_server = "Gunicorn"
        else:
            intel.web_server = intel.server_header

    # --- HTML / Cookie Technology Fingerprinting ---
    
    # Cookies Analysis
    cookies = response.cookies
    cookie_names = [c.name for c in cookies]
    cookie_names_lower = [name.lower() for name in cookie_names]
    
    # Programming Language Indication
    languages = []
    if "phpsessid" in cookie_names_lower or "php" in intel.x_powered_by.lower() or ".php" in html_lower:
        languages.append("PHP")
    if "asp.net_sessionid" in cookie_names_lower or "__viewstate" in html_lower or "asp" in intel.x_powered_by.lower():
        languages.append("ASP.NET / C#")
    if "jsessionid" in cookie_names_lower or ".jsp" in html_lower:
        languages.append("Java")
    if "sessionid" in cookie_names_lower or "csrftoken" in cookie_names_lower:
        # Django
        languages.append("Python (Django)")
    elif "session" in cookie_names_lower and ("flask" in html_lower or "gunicorn" in intel.server_header.lower()):
        languages.append("Python (Flask)")
    intel.programming_language = ", ".join(languages) if languages else ""

    # Framework
    frameworks = []
    if "/_next/" in html_lower or "next.js" in intel.x_powered_by.lower():
        frameworks.append("Next.js")
    if "window.__nuxt__" in html_lower:
        frameworks.append("Nuxt.js")
    if "laravel_session" in cookie_names_lower or "laravel" in intel.x_powered_by.lower():
        frameworks.append("Laravel")
    if "django" in html_lower or "csrfmiddlewaretoken" in html_lower:
        frameworks.append("Django")
    if "spring" in html_lower or "jsessionid" in cookie_names_lower:
        frameworks.append("Spring Boot")
    intel.framework = ", ".join(frameworks) if frameworks else ""

    # CMS
    cms_list = []
    if "/wp-content/" in html_lower or "/wp-includes/" in html_lower or "wordpress" in html_lower:
        cms_list.append("WordPress")
    if "/media/system/js/" in html_lower or "joomla" in html_lower:
        cms_list.append("Joomla")
    if "drupal.settings" in html_lower or "drupal" in html_lower:
        cms_list.append("Drupal")
    intel.cms = ", ".join(cms_list) if cms_list else ""

    # JS Frameworks
    js_list = []
    if "react" in html_lower or "data-reactroot" in html_lower:
        js_list.append("React")
    if "vue" in html_lower or "data-v-" in html_lower:
        js_list.append("Vue")
    if "angular" in html_lower or "ng-version" in html_lower or "ng-app" in html_lower:
        js_list.append("Angular")
    if "jquery" in html_lower:
        js_list.append("jQuery")
    intel.javascript_framework = ", ".join(js_list) if js_list else ""

    # --- Login Discovery ---
    # Try to find if it is a login page or contains a login form
    # 1. Login page check (current URL or content indicators)
    login_patterns = ["login", "signin", "masuk", "auth", "portal", "sso"]
    current_path = response.url.lower()
    
    if any(p in current_path for p in login_patterns):
        intel.has_login_page = True
        intel.login_url_guess = response.url
    else:
        # Scan links in HTML for login keywords
        login_link_match = re.search(r'href=["\']([^"\']*(?:login|signin|masuk|auth)[^"\']*)["\']', html_lower)
        if login_link_match:
            intel.has_login_page = True
            guess_path = login_link_match.group(1)
            # Resolve relative URLs
            if guess_path.startswith("/"):
                from urllib.parse import urljoin
                intel.login_url_guess = urljoin(response.url, guess_path)
            else:
                intel.login_url_guess = guess_path
                
    # 2. Form & Inputs analysis
    forms = re.findall(r'<form[^>]*>.*?</form>', html, re.DOTALL | re.IGNORECASE)
    if forms:
        for form in forms:
            form_lower = form.lower()
            # If the form looks like a login form (has password field)
            if 'type="password"' in form_lower or "type='password'" in form_lower or 'name="password"' in form_lower:
                intel.has_login_form = True
                
                # Count input fields in this form
                inputs = re.findall(r'<input[^>]*>', form, re.IGNORECASE)
                intel.input_fields_count = max(intel.input_fields_count, len(inputs))
                
                # Check fields
                if 'type="email"' in form_lower or 'name="email"' in form_lower:
                    intel.has_email_field = True
                if 'name="username"' in form_lower or 'name="user"' in form_lower or 'name="login"' in form_lower:
                    intel.has_username_field = True
                if 'type="password"' in form_lower or 'name="password"' in form_lower:
                    intel.has_password_field = True
    else:
        # Fallback: check input fields directly if no form tags wrapped them cleanly
        inputs = re.findall(r'<input[^>]*>', html, re.IGNORECASE)
        if inputs:
            intel.input_fields_count = len(inputs)
            for inp in inputs:
                inp_lower = inp.lower()
                if 'type="password"' in inp_lower or 'name="password"' in inp_lower:
                    intel.has_password_field = True
                if 'type="email"' in inp_lower or 'name="email"' in inp_lower:
                    intel.has_email_field = True
                if 'name="username"' in inp_lower or 'name="user"' in inp_lower or 'name="login"' in inp_lower:
                    intel.has_username_field = True

    # --- Security Features ---
    # Captcha detection
    captcha_keywords = ["g-recaptcha", "h-captcha", "cf-turnstile", "recaptcha/api.js", "hcaptcha.com", "captcha"]
    if any(k in html_lower for k in captcha_keywords):
        intel.has_captcha = True
        
    # SSO detection
    sso_keywords = ["login with google", "sign in with microsoft", "keycloak", "okta", "oauth2", "saml", "auth0"]
    if any(k in html_lower for k in sso_keywords):
        intel.has_sso = True
        
    # Security Cookies
    sec_cookies = []
    for c in cookies:
        flags = []
        if c.secure:
            flags.append("Secure")
        if c.has_nonstandard_attr('httponly') or getattr(c, 'httponly', False):
            flags.append("HttpOnly")
        sec_cookies.append(f"{c.name}({', '.join(flags) if flags else 'None'})")
    intel.security_cookies = ", ".join(sec_cookies) if sec_cookies else ""
    
    # Security Headers
    sec_headers = []
    for h in ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Strict-Transport-Security"]:
        if h in headers:
            sec_headers.append(h)
    intel.security_headers = ", ".join(sec_headers) if sec_headers else ""
    
    return intel
