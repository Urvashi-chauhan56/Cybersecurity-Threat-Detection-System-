import pandas as pd


def combine_alerts(login_alerts: pd.DataFrame, network_alerts: pd.DataFrame) -> pd.DataFrame:
    frames = [f for f in [login_alerts, network_alerts] if f is not None and not f.empty]
    if not frames:
        return pd.DataFrame()
    combined = pd.concat(frames, ignore_index=True)
    sev_order = {"High": 0, "Medium": 1, "Low": 2}
    combined["_rank"] = combined["severity"].map(sev_order).fillna(3)
    combined = combined.sort_values(["_rank", "score"], ascending=[True, False]).drop(columns=["_rank"])
    return combined.reset_index(drop=True)


def alerts_to_csv_bytes(df: pd.DataFrame) -> bytes:
    return df.to_csv(index=False).encode("utf-8")