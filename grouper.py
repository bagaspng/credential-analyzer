import logging
import pandas as pd

logger = logging.getLogger(__name__)

def group_by_domain(df: pd.DataFrame) -> pd.DataFrame:
    """
    Groups credentials by their registered domain, calculates statistics, 
    and sorts the result by credential count in descending order.
    """
    logger.info("Starting domain grouping process")
    
    if df.empty:
        logger.warning("Empty DataFrame passed to grouper")
        return pd.DataFrame(columns=["registered_domain", "credential_count"])

    if "registered_domain" not in df.columns:
        raise KeyError("The DataFrame does not contain the 'registered_domain' column required for grouping.")

    # Clean registered_domain (replace empty strings or NaN with 'Unknown/Invalid')
    df_clean = df.copy()
    df_clean["registered_domain"] = df_clean["registered_domain"].fillna("").astype(str).str.strip()
    df_clean.loc[df_clean["registered_domain"] == "", "registered_domain"] = "unknown_domain"

    # Perform grouping
    grouped = (
        df_clean.groupby("registered_domain")
        .size()
        .reset_index(name="credential_count")
        .sort_values(by="credential_count", ascending=False)
    )
    
    logger.info(f"Grouped successfully into {len(grouped)} unique registered domains")
    return grouped
