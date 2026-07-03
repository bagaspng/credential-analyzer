import logging
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

@dataclass(frozen=True)
class ParsedCredential:
    url: str
    username: str
    password: str


def parse_line(line: str) -> Optional[ParsedCredential]:
    """
    Parses a single line of credential from the dataset.
    Format: <scheme>://<domain>[:port][path]:<username>:<password>
    
    Handles cases with ports, non-standard schemes, and special characters.
    """
    line = line.strip()
    if not line:
        return None

    try:
        if "://" not in line:
            # Fallback for simple formats without scheme
            parts = line.split(":", 2)
            if len(parts) == 3:
                return ParsedCredential(url=parts[0], username=parts[1], password=parts[2])
            elif len(parts) == 2:
                return ParsedCredential(url=parts[0], username=parts[1], password="")
            logger.warning(f"Failed parsing line (no scheme and invalid columns): {line}")
            return None

        protocol, rest = line.split("://", 1)
        parts = rest.split(":")
        
        if len(parts) < 2:
            logger.warning(f"Failed parsing line (insufficient parts): {line}")
            return None
            
        is_port = False
        port_val = parts[1]
        
        # Check if the second part represents a port/path component of the URL
        if "/" in port_val:
            potential_port = port_val.split("/", 1)[0]
            if potential_port.isdigit():
                val = int(potential_port)
                if 0 <= val <= 65535:
                    is_port = True
        else:
            # If no slash, it can only be a port if we have at least 4 parts (host + port + username + password)
            if len(parts) >= 4 and port_val.isdigit():
                val = int(port_val)
                if 0 <= val <= 65535:
                    is_port = True

        if is_port:
            url = protocol + "://" + parts[0] + ":" + parts[1]
            remaining = parts[2:]
        else:
            url = protocol + "://" + parts[0]
            remaining = parts[1:]
            
        if len(remaining) >= 2:
            username = remaining[0]
            password = ":".join(remaining[1:])
            return ParsedCredential(url=url, username=username, password=password)
        elif len(remaining) == 1:
            username = remaining[0]
            password = ""
            return ParsedCredential(url=url, username=username, password=password)
            
        logger.warning(f"Failed parsing line (could not extract credentials): {line}")
        return None
    except Exception as e:
        logger.error(f"Error parsing line '{line}': {e}", exc_info=True)
        return None
