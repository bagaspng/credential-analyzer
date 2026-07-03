import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from pathlib import Path
import pandas as pd
from tqdm import tqdm

from fingerprinter import analyze_domain, create_session, DomainIntelligence
from reporter import generate_intelligence_summaries

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("intelligence.log", encoding="utf-8"),
        logging.StreamHandler()
    ]
)
# Quiet down connection retry warnings from urllib3/requests to avoid terminal clutter
logging.getLogger("urllib3").setLevel(logging.ERROR)
logging.getLogger("requests").setLevel(logging.ERROR)

logger = logging.getLogger(__name__)

INPUT_FILE = Path("output/grouped_domains.csv")
OUTPUT_FILE = Path("output/domain_intelligence.csv")
OUTPUT_DIR = Path("output")

# Thread lock for safe append writing to CSV
write_lock = threading.Lock()

def save_checkpoint(intel: DomainIntelligence, filepath: Path) -> None:
    """
    Appends a single DomainIntelligence result to the CSV file thread-safely.
    Creates the file and writes headers if it doesn't exist.
    """
    row_df = pd.DataFrame([asdict(intel)])
    
    with write_lock:
        file_exists = filepath.exists()
        # Append mode 'a'
        row_df.to_csv(
            filepath, 
            mode='a', 
            index=False, 
            header=not file_exists, 
            encoding="utf-8"
        )


def main():
    logger.info("Starting Website Intelligence & Fingerprint (Phase 2)...")
    
    # 1. Validate inputs
    if not INPUT_FILE.exists():
        logger.error(f"Input file not found at: {INPUT_FILE}. Please run Phase 1 first.")
        return
        
    try:
        domains_df = pd.read_csv(INPUT_FILE)
    except Exception as e:
        logger.error(f"Failed to read input CSV: {e}")
        return
        
    if "registered_domain" not in domains_df.columns:
        logger.error("Input CSV must contain a 'registered_domain' column.")
        return
        
    all_domains = domains_df["registered_domain"].dropna().unique().tolist()
    total_domains = len(all_domains)
    logger.info(f"Loaded {total_domains} unique domains from {INPUT_FILE}")
    
    # 2. Check resume/checkpoint status
    processed_domains = set()
    if OUTPUT_FILE.exists():
        try:
            # Read only registered_domain column to save memory
            existing_df = pd.read_csv(OUTPUT_FILE, usecols=["registered_domain"])
            processed_domains = set(existing_df["registered_domain"].dropna().tolist())
            logger.info(f"Resume checkpoint found. Already processed: {len(processed_domains)} domains.")
        except Exception as e:
            logger.warning(f"Could not parse existing intelligence CSV ({e}). Starting fresh.")
            
    # Filter domains to process
    domains_to_process = [d for d in all_domains if d not in processed_domains]
    remaining_count = len(domains_to_process)
    
    if remaining_count == 0:
        logger.info("All domains have already been processed.")
        # Re-generate summaries from output file
        try:
            intel_df = pd.read_csv(OUTPUT_FILE)
            generate_intelligence_summaries(intel_df, OUTPUT_DIR)
        except Exception as e:
            logger.error(f"Failed to generate summaries from completed CSV: {e}")
        return
        
    logger.info(f"Domains remaining to analyze: {remaining_count}")
    
    # Setup HTTP Session
    session = create_session(retries=1, timeout=5.0)
    
    # Concurrency configuration
    max_workers = 50  # Adjust based on system/network limits
    logger.info(f"Starting ThreadPoolExecutor with {max_workers} workers...")
    
    # Process domains in parallel
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks
            future_to_domain = {
                executor.submit(analyze_domain, domain, session, 5.0): domain 
                for domain in domains_to_process
            }
            
            # Use tqdm to show real-time progress
            with tqdm(total=remaining_count, desc="Analyzing websites", unit="domain") as pbar:
                for future in as_completed(future_to_domain):
                    domain = future_to_domain[future]
                    try:
                        result = future.result()
                        # Save result immediately to checkpoint CSV
                        save_checkpoint(result, OUTPUT_FILE)
                    except Exception as exc:
                        logger.error(f"Domain {domain} generated an exception: {exc}")
                    finally:
                        pbar.update(1)
                        
    except KeyboardInterrupt:
        logger.warning("Process interrupted by user. Saving checkpoints and exiting safely...")
        return
        
    # 3. Generate summary files
    logger.info("Generating summary reports...")
    try:
        intel_df = pd.read_csv(OUTPUT_FILE)
        generate_intelligence_summaries(intel_df, OUTPUT_DIR)
        print("\nPhase 2 Complete!")
        print(f"Total domains analyzed: {len(intel_df)}")
        print(f"Results stored in '{OUTPUT_FILE}'")
        print(f"Summaries stored in '{OUTPUT_DIR}/'")
    except Exception as e:
        logger.error(f"Failed to generate final summary reports: {e}", exc_info=True)


if __name__ == "__main__":
    main()
