import logging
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
