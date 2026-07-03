"""
main_classifier.py – Phase 3 entry point: Login Flow Classifier

Input  : output/domain_intelligence.csv  (produced by Phase 2)
Output : output/flow_classification.csv
         output/flow_summary.csv
         output/unknown_flows.csv

Features:
  - Reads only rows that have a login_url_guess from Phase 2
  - Concurrent execution (ThreadPoolExecutor)
  - Incremental checkpoint: appends each result immediately so progress
    is never lost on interruption (Ctrl+C safe)
  - Resume: already-processed domains are skipped on restart
"""

import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pandas as pd
from tqdm import tqdm

from classifier import classify_domain
from feature_extractor import create_session
from reporter import generate_flow_reports

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s – %(message)s",
    handlers=[
        logging.FileHandler("classifier.log", encoding="utf-8"),
        logging.StreamHandler(),
    ],
)
logging.getLogger("urllib3").setLevel(logging.ERROR)
logging.getLogger("requests").setLevel(logging.ERROR)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
INPUT_INTEL = Path("output/domain_intelligence.csv")
OUTPUT_FILE = Path("output/flow_classification.csv")
OUTPUT_DIR  = Path("output")

# ---------------------------------------------------------------------------
# Thread-safe checkpoint writer
# ---------------------------------------------------------------------------
_write_lock = threading.Lock()


def _append_row(row: dict, filepath: Path) -> None:
    """Append a single result dict to CSV, writing the header only on first write."""
    df_row = pd.DataFrame([row])
    with _write_lock:
        header_needed = not filepath.exists()
        df_row.to_csv(
            filepath,
            mode="a",
            index=False,
            header=header_needed,
            encoding="utf-8",
        )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    logger.info("=== Phase 3: Login Flow Classifier ===")

    # 1. Load Phase 2 output
    if not INPUT_INTEL.exists():
        logger.error(f"Input not found: {INPUT_INTEL}. Run Phase 2 first.")
        return

    intel_df = pd.read_csv(INPUT_INTEL)
    logger.info(f"Loaded {len(intel_df)} rows from {INPUT_INTEL}")

    # 2. Keep only rows that actually have a login URL candidate
    has_url = intel_df["login_url_guess"].notna() & (intel_df["login_url_guess"].astype(str).str.strip() != "")
    candidates = intel_df[has_url][["registered_domain", "login_url_guess"]].copy()
    logger.info(f"Domains with a login URL candidate: {len(candidates)}")

    # 3. Resume: skip already-processed domains
    processed: set[str] = set()
    if OUTPUT_FILE.exists():
        try:
            done_df = pd.read_csv(OUTPUT_FILE, usecols=["registered_domain"])
            processed = set(done_df["registered_domain"].dropna().tolist())
            logger.info(f"Resuming – already classified: {len(processed)} domains")
        except Exception as exc:
            logger.warning(f"Could not read checkpoint: {exc}. Starting fresh.")

    todo = candidates[~candidates["registered_domain"].isin(processed)]
    logger.info(f"Remaining to classify: {len(todo)}")

    if todo.empty:
        logger.info("All domains already classified. Generating summary reports…")
        _generate_final_reports()
        return

    # 4. Create shared HTTP session
    session = create_session(retries=1, timeout=8.0)

    # 5. Concurrent classification with incremental checkpointing
    MAX_WORKERS = 40
    logger.info(f"Starting ThreadPoolExecutor with {MAX_WORKERS} workers…")

    try:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {
                executor.submit(
                    classify_domain,
                    row["registered_domain"],
                    row["login_url_guess"],
                    session,
                    8.0,
                ): row["registered_domain"]
                for _, row in todo.iterrows()
            }

            with tqdm(total=len(todo), desc="Classifying login flows", unit="domain") as pbar:
                for future in as_completed(futures):
                    domain = futures[future]
                    try:
                        result = future.result()
                        _append_row(result, OUTPUT_FILE)
                    except Exception as exc:
                        logger.error(f"[{domain}] Unhandled error: {exc}")
                    finally:
                        pbar.update(1)

    except KeyboardInterrupt:
        logger.warning("Interrupted by user – checkpoint saved, safe to restart.")
        return

    # 6. Generate summary reports from the complete classification CSV
    _generate_final_reports()


def _generate_final_reports() -> None:
    try:
        flow_df = pd.read_csv(OUTPUT_FILE)
        generate_flow_reports(flow_df, OUTPUT_DIR)

        print("\n✓ Phase 3 complete!")
        print(f"  Classified rows  : {len(flow_df)}")
        print(f"  Output directory : {OUTPUT_DIR}/")
    except Exception as exc:
        logger.error(f"Failed to generate reports: {exc}", exc_info=True)


if __name__ == "__main__":
    main()
