"""
classifier.py – thin orchestrator that ties feature extraction + rule engine
together and returns a single result dict ready for CSV output.
"""

import logging
from dataclasses import asdict
from typing import Optional

import requests

from feature_extractor import LoginFeatures, extract_features
from rule_engine import classify

logger = logging.getLogger(__name__)


def classify_domain(
    registered_domain: str,
    login_url: Optional[str],
    session: requests.Session,
    timeout: float = 8.0,
) -> dict:
    """
    End-to-end classification for one domain.

    Returns a flat dict suitable for appending to a CSV file.
    """
    features: LoginFeatures = extract_features(
        registered_domain=registered_domain,
        login_url=login_url,
        session=session,
        timeout=timeout,
    )

    flow_label: str = classify(features)

    result = asdict(features)
    result["flow_label"] = flow_label
    return result
