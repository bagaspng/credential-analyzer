import logging
from pathlib import Path
import pandas as pd
from tqdm import tqdm

from parser import parse_line
from normalizer import normalize_url
from grouper import group_by_domain
from reporter import generate_reports

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("analyzer.log", encoding="utf-8"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

INPUT_FILE = Path("input/credential.txt")
OUTPUT_DIR = Path("output")

def main():
    logger.info("Starting Credential Dataset Analyzer...")
    
    if not INPUT_FILE.exists():
        logger.error(f"Input file not found at: {INPUT_FILE}")
        return
        
    records = []
    total_lines = 0
    parsed_success = 0
    normalized_success = 0
    errors_count = 0
    
    # Pre-count total lines for accurate progress bar estimation
    logger.info("Scanning dataset size...")
    try:
        with open(INPUT_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for _ in f:
                total_lines += 1
    except Exception as e:
        logger.error(f"Error scanning input file: {e}")
        return
            
    logger.info(f"Total records to process: {total_lines}")
    
    # Process lines with tqdm progress bar
    with open(INPUT_FILE, "r", encoding="utf-8", errors="ignore") as f:
        # Wrap f in tqdm for console progress updates
        for line in tqdm(f, total=total_lines, desc="Processing credentials", unit="line"):
            # 1. Parse line
            parsed = parse_line(line)
            if parsed is None:
                errors_count += 1
                continue
                
            parsed_success += 1
            
            # 2. Normalize URL and domain info
            domain_info = normalize_url(parsed.url)
            if domain_info is None:
                errors_count += 1
                continue
                
            normalized_success += 1
            
            # 3. Store normalized record
            records.append({
                "url": parsed.url,
                "username": parsed.username,
                "password": parsed.password,
                "hostname": domain_info.hostname,
                "registered_domain": domain_info.registered_domain,
                "subdomain": domain_info.subdomain,
                "suffix": domain_info.suffix
            })
            
    logger.info(f"Processing finished. Success: {normalized_success}/{total_lines}, Failures: {errors_count}")
    
    if not records:
        logger.error("No valid credentials could be parsed and normalized. Skipping report generation.")
        return
        
    # Convert to pandas DataFrame
    df = pd.DataFrame(records)
    
    # 4. Group domains by registered domain and count credentials
    grouped_df = group_by_domain(df)
    
    # 5. Export results and generate statistics report
    generate_reports(df, grouped_df, OUTPUT_DIR)
    
    print("\nProcessing Complete!")
    print(f"Total processed: {total_lines}")
    print(f"Successfully normalized: {normalized_success}")
    print(f"Skipped/Errors: {errors_count}")
    print(f"Results stored in '{OUTPUT_DIR}/' folder.")

if __name__ == "__main__":
    main()