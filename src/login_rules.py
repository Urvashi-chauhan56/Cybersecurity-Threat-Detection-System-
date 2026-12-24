import pandas as pd

from src.config import MODEL_VERSION
from src.ingestion import mask_identifier


def detect_login_threats(
    df: pd.DataFrame, failure_threshold: int = 3, window_minutes: int = 15
) -> pd.DataFrame:
    """Detect repeated failed logins and success-after-failure sequences."""
    if df.empty:
        return pd.DataFrame()

    work = df.copy()
    work["status_norm"] = work["status"].astype(str).str.strip().str.lower()
    work = work.sort_values("timestamp")

    alerts = []
    alert_idx = 1

    # Check per (user_id, source_ip) within rolling window
    for (user_id, source_ip), grp in work.groupby(["user_id", "source_ip"]):
        grp = grp.sort_values("timestamp").reset_index(drop=True)
        fails = grp[grp["status_norm"].isin(["failed", "failure", "fail", "denied"])]

        if len(fails) >= failure_threshold:
            span = (fails["timestamp"].max() - fails["timestamp"].min()).total_seconds() / 60.0
            if span <= window_minutes or len(fails) >= failure_threshold + 2:
                reasons = ["REPEATED_FAILURES"]
                severity = "Medium"
                # Check if a success occurred after failures
                last_fail_ts = fails["timestamp"].max()
                succ_after = grp[
                    (grp["status_norm"].isin(["success", "ok", "allow"]))
                    & (grp["timestamp"] >= last_fail_ts)
                ]
                if not succ_after.empty:
                    reasons.append("SUCCESS_AFTER_FAILURE")
                    severity = "High"
                elif len(fails) >= failure_threshold + 2:
                    severity = "High"

                alerts.append(
                    {
                        "alert_id": f"LGN-{alert_idx:04d}",
                        "event_time": last_fail_ts.strftime("%Y-%m-%d %H:%M"),
                        "entity_type": "user / ip",
                        "entity_masked": f"{mask_identifier(user_id)} ({mask_identifier(source_ip)})",
                        "detection_type": "Login Rule Engine",
                        "severity": severity,
                        "score": round(min(1.0, len(fails) / (failure_threshold + 3)), 3),
                        "reason_codes": ", ".join(reasons),
                        "evidence_summary": f"{len(fails)} failed logins within {span:.1f} min.",
                        "model_version": MODEL_VERSION,
                    }
                )
                alert_idx += 1

    return pd.DataFrame(alerts)