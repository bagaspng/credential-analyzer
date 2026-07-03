import sys
from pathlib import Path

# Allow imports from the project root when running from tests/
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
from fingerprinter import analyze_domain, create_session
from dataclasses import asdict

def test_top_domains():
    input_file = Path("output/grouped_domains.csv")
    if not input_file.exists():
        print("Please run Phase 1 first.")
        return
        
    df = pd.read_csv(input_file)
    top_5 = df.head(5)["registered_domain"].tolist()
    print(f"Top 5 domains to test: {top_5}")
    
    session = create_session(retries=1, timeout=5.0)
    
    results = []
    for domain in top_5:
        print(f"\nAnalyzing: {domain}...")
        res = analyze_domain(domain, session, timeout=5.0)
        print(f"Status: {res.http_status}")
        print(f"Server: {res.web_server}")
        print(f"CDN: {res.cdn}")
        print(f"WAF: {res.waf}")
        print(f"Login Page: {res.has_login_page} (Guess: {res.login_url_guess})")
        print(f"Has SSO: {res.has_sso}")
        print(f"Has Captcha: {res.has_captcha}")
        results.append(asdict(res))
        
    # Create temporary dataframe and print
    results_df = pd.DataFrame(results)
    print("\nTest results summary:")
    print(results_df[["registered_domain", "http_status", "web_server", "cdn", "has_login_page"]])

if __name__ == "__main__":
    test_top_domains()
