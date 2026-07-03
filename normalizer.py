import logging
from dataclasses import dataclass
from typing import Optional, Dict
from urllib.parse import urlparse
import tldextract

logger = logging.getLogger(__name__)

@dataclass(frozen=True)
class NormalizedDomain:
    hostname: str
    registered_domain: str
    subdomain: str
    suffix: str

# Simple in-memory cache to prevent redundant tldextract lookups
# This yields a major performance boost for large datasets with repetitive domains.
_tld_cache: Dict[str, NormalizedDomain] = {}

def normalize_url(url: str) -> Optional[NormalizedDomain]:
    """
    Extracts and normalizes domain components from a URL.
    Uses tldextract to accurately extract registered domain, subdomain, and suffix.
    Implements caching for high performance on large datasets.
    """
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        
        # If hostname is not resolved by urlparse (e.g., in some malformed or direct schemes),
        # try to fallback or clean the URL scheme to extract it.
        if hostname is None:
            if not url.startswith(("http://", "https://")):
                parsed = urlparse("http://" + url)
                hostname = parsed.hostname
            
        if hostname is None:
            logger.warning(f"Could not extract hostname from URL: {url}")
            return None

        # Clean hostname of case sensitivity
        hostname = hostname.lower()

        # Check cache first
        if hostname in _tld_cache:
            return _tld_cache[hostname]

        # Extract TLD info
        ext = tldextract.extract(hostname)
        
        normalized = NormalizedDomain(
            hostname=hostname,
            registered_domain=ext.registered_domain,
            subdomain=ext.subdomain,
            suffix=ext.suffix
        )
        
        # Save to cache
        _tld_cache[hostname] = normalized
        return normalized
    except Exception as e:
        logger.error(f"Error normalizing URL '{url}': {e}", exc_info=True)
        return None
