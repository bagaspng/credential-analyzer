import logging
import re
from pathlib import Path
import pandas as pd

logger = logging.getLogger(__name__)

def generate_reports(
    df: pd.DataFrame, 
    grouped_df: pd.DataFrame, 
    output_dir: Path
) -> None:
    """
    Saves the dataframes and generates statistics text report in the specified output directory.
    """
    logger.info(f"Generating reports and saving to directory: {output_dir}")
    
    # Ensure output directory exists
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # 1. Save normalized credentials CSV
    normalized_path = output_dir / "normalized_credentials.csv"
    df.to_csv(normalized_path, index=False, encoding="utf-8")
    logger.info(f"Saved normalized credentials to {normalized_path}")
    
    # 2. Save grouped domains CSV
    grouped_path = output_dir / "grouped_domains.csv"
    grouped_df.to_csv(grouped_path, index=False, encoding="utf-8")
    logger.info(f"Saved grouped domains to {grouped_path}")
    
    # 3. Save statistics report
    stats_path = output_dir / "statistics.txt"
    total_credentials = len(df)
    unique_domains = len(grouped_df)
    
    try:
        with open(stats_path, "w", encoding="utf-8") as f:
            f.write(f"Total Credentials : {total_credentials}\n")
            f.write(f"Unique Domains    : {unique_domains}\n\n")
            
            f.write("Top 20 Domains\n")
            f.write("=============================\n")
            
            # Write top 20 domains formatted nicely
            for _, row in grouped_df.head(20).iterrows():
                domain = str(row["registered_domain"])
                count = int(row["credential_count"])
                f.write(f"{domain:<35} {count}\n")
                
        logger.info(f"Saved statistics report to {stats_path}")
    except Exception as e:
        logger.error(f"Failed to write statistics file: {e}", exc_info=True)
        raise


def generate_intelligence_summaries(
    intel_df: pd.DataFrame,
    output_dir: Path
) -> None:
    """
    Generates three summary CSV reports: technology_summary.csv, login_summary.csv, and security_summary.csv
    based on the domain intelligence DataFrame.
    """
    logger.info("Generating Website Intelligence summaries...")
    output_dir.mkdir(parents=True, exist_ok=True)
    
    if intel_df.empty:
        logger.warning("Empty intelligence DataFrame. Summary files will be empty.")
        pd.DataFrame(columns=["Category", "Technology", "Count"]).to_csv(output_dir / "technology_summary.csv", index=False)
        pd.DataFrame(columns=["Metric", "Count"]).to_csv(output_dir / "login_summary.csv", index=False)
        pd.DataFrame(columns=["Security Feature", "Count"]).to_csv(output_dir / "security_summary.csv", index=False)
        return

    # --- 1. Technology Summary ---
    tech_data = []
    
    # Helper to count comma-separated values in columns
    def count_tech(col_name, category_label):
        counts = {}
        for val in intel_df[col_name].dropna():
            if not val or str(val).strip() == "":
                continue
            parts = [p.strip() for p in str(val).split(",")]
            for p in parts:
                if p:
                    counts[p] = counts.get(p, 0) + 1
        for tech, count in sorted(counts.items(), key=lambda x: x[1], reverse=True):
            tech_data.append({"Category": category_label, "Technology": tech, "Count": count})

    count_tech("web_server", "Web Server")
    count_tech("framework", "Framework")
    count_tech("cms", "CMS")
    count_tech("programming_language", "Programming Language")
    count_tech("javascript_framework", "JavaScript Framework")
    count_tech("cdn", "CDN")
    count_tech("reverse_proxy", "Reverse Proxy")
    count_tech("waf", "WAF")
    
    tech_summary_df = pd.DataFrame(tech_data)
    tech_summary_df.to_csv(output_dir / "technology_summary.csv", index=False, encoding="utf-8")
    
    # --- 2. Login Summary ---
    login_metrics = {
        "Has Login Page": int(intel_df["has_login_page"].sum()),
        "Has Login Form": int(intel_df["has_login_form"].sum()),
        "Has Email Field": int(intel_df["has_email_field"].sum()),
        "Has Username Field": int(intel_df["has_username_field"].sum()),
        "Has Password Field": int(intel_df["has_password_field"].sum()),
    }
    
    valid_inputs = intel_df[intel_df["input_fields_count"] > 0]["input_fields_count"]
    if not valid_inputs.empty:
        login_metrics["Avg Input Fields (When Present)"] = round(float(valid_inputs.mean()), 2)
        login_metrics["Max Input Fields"] = int(valid_inputs.max())
    else:
        login_metrics["Avg Input Fields (When Present)"] = 0.0
        login_metrics["Max Input Fields"] = 0

    login_summary_df = pd.DataFrame([{"Metric": k, "Count": v} for k, v in login_metrics.items()])
    login_summary_df.to_csv(output_dir / "login_summary.csv", index=False, encoding="utf-8")
    
    # --- 3. Security Summary ---
    header_counts = {}
    for headers_str in intel_df["security_headers"].dropna():
        if not headers_str or str(headers_str).strip() == "":
            continue
        for h in [h.strip() for h in str(headers_str).split(",")]:
            if h:
                header_counts[h] = header_counts.get(h, 0) + 1

    security_metrics = {
        "HTTPS Redirect": int(intel_df["https_redirect"].sum()),
        "HSTS Enabled (via strict-transport-security)": int(intel_df["hsts"].sum()),
        "CAPTCHA Detected": int(intel_df["has_captcha"].sum()),
        "SSO Indication": int(intel_df["has_sso"].sum()),
    }
    
    for header, count in sorted(header_counts.items(), key=lambda x: x[1], reverse=True):
        security_metrics[f"Header: {header}"] = count

    secure_cookie_count = 0
    httponly_cookie_count = 0
    for cookies_str in intel_df["security_cookies"].dropna():
        if not cookies_str or str(cookies_str).strip() == "":
            continue
        secure_cookie_count += len(re.findall(r"Secure", str(cookies_str)))
        httponly_cookie_count += len(re.findall(r"HttpOnly", str(cookies_str)))
        
    security_metrics["Secure Cookies Found"] = secure_cookie_count
    security_metrics["HttpOnly Cookies Found"] = httponly_cookie_count

    security_summary_df = pd.DataFrame([{"Security Feature": k, "Count": v} for k, v in security_metrics.items()])
    security_summary_df.to_csv(output_dir / "security_summary.csv", index=False, encoding="utf-8")
    
    logger.info("Website Intelligence summaries generated successfully.")


# ---------------------------------------------------------------------------
# Phase 3 – Login Flow Classification reports
# ---------------------------------------------------------------------------

def generate_flow_reports(flow_df: pd.DataFrame, output_dir: Path) -> None:
    """
    Generates three output files from a flow classification DataFrame:
      - flow_classification.csv  – full per-domain results
      - flow_summary.csv         – count & percentage per flow label
      - unknown_flows.csv        – rows whose flow_label is 'Unknown'
    """
    logger.info("Generating Login Flow Classification reports…")
    output_dir.mkdir(parents=True, exist_ok=True)

    if flow_df.empty:
        logger.warning("Empty flow DataFrame – creating empty output files.")
        for name in ("flow_classification.csv", "flow_summary.csv", "unknown_flows.csv"):
            pd.DataFrame().to_csv(output_dir / name, index=False)
        return

    # 1. Full classification output
    classification_path = output_dir / "flow_classification.csv"
    flow_df.to_csv(classification_path, index=False, encoding="utf-8")
    logger.info(f"Saved flow_classification.csv → {classification_path}")

    # 2. Summary: count + percentage per label
    summary = (
        flow_df["flow_label"]
        .value_counts()
        .reset_index()
    )
    summary.columns = ["flow_label", "count"]
    summary["percentage"] = (summary["count"] / len(flow_df) * 100).round(2)
    summary_path = output_dir / "flow_summary.csv"
    summary.to_csv(summary_path, index=False, encoding="utf-8")
    logger.info(f"Saved flow_summary.csv → {summary_path}")

    # 3. Unknown flows for manual review
    unknown_df = flow_df[flow_df["flow_label"] == "Unknown"].copy()
    unknown_path = output_dir / "unknown_flows.csv"
    unknown_df.to_csv(unknown_path, index=False, encoding="utf-8")
    logger.info(
        f"Saved unknown_flows.csv → {unknown_path} "
        f"({len(unknown_df)} rows)"
    )

    logger.info("Login Flow Classification reports generated successfully.")
