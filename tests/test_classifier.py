import sys
from pathlib import Path

# Allow imports from the project root when running from tests/
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
from feature_extractor import create_session
from classifier import classify_domain

intel = pd.read_csv('output/domain_intelligence.csv')
samples = intel[intel['login_url_guess'].notna()].head(8)

session = create_session(retries=1, timeout=8.0)

for _, row in samples.iterrows():
    result = classify_domain(row['registered_domain'], row['login_url_guess'], session, timeout=8.0)
    domain = result['registered_domain']
    flow   = result['flow_label']
    status = result['fetch_status']
    pw     = result['has_password_field']
    google = result['has_google_oauth']
    ms     = result['has_microsoft_sso']
    recap  = result['has_recaptcha']
    print(f"{domain:<35} flow={flow:<35} status={status}  pw={pw} google={google} ms={ms} recap={recap}")
