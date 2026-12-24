import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from src.config import DEFAULT_SEED, MODEL_VERSION
from src.ingestion import mask_identifier


def detect_network_anomalies(
    df: pd.DataFrame, contamination: float = 0.06, random_state: int = DEFAULT_SEED
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Run Isolation Forest on scaled, log-transformed network traffic features."""
    if df.empty:
        return df.copy(), pd.DataFrame()

    work = df.copy()
    num_cols = ["duration", "bytes_in", "bytes_out", "packets_in", "packets_out"]
    for col in num_cols:
        work[col] = pd.to_numeric(work[col], errors="coerce").fillna(0.0).clip(lower=0.0)

    # Log-transform skewed byte/packet counts
    feats = pd.DataFrame(
        {
            "log_duration": np.log1p(work["duration"]),
            "log_bytes_in": np.log1p(work["bytes_in"]),
            "log_bytes_out": np.log1p(work["bytes_out"]),
            "log_packets_in": np.log1p(work["packets_in"]),
            "log_packets_out": np.log1p(work["packets_out"]),
        }
    )

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(feats)

    model = IsolationForest(
        n_estimators=150, contamination=contamination, random_state=random_state
    )
    preds = model.fit_predict(X_scaled)
    # Higher score = more anomalous (invert decision_function)
    raw_scores = -model.decision_function(X_scaled)

    work["anomaly_flag"] = preds == -1
    work["anomaly_score"] = np.round(raw_scores, 4)

    anoms = work[work["anomaly_flag"]].sort_values("anomaly_score", ascending=False)
    alerts = []
    for idx, (_, row) in enumerate(anoms.iterrows(), start=1):
        score = float(row["anomaly_score"])
        severity = "High" if score >= np.percentile(raw_scores, 97) else "Medium"
        src = mask_identifier(row.get("source_ip", "unknown"))
        alerts.append(
            {
                "alert_id": f"NET-{idx:04d}",
                "event_time": row["timestamp"].strftime("%Y-%m-%d %H:%M"),
                "entity_type": "source_ip",
                "entity_masked": src,
                "detection_type": "Isolation Forest",
                "severity": severity,
                "score": round(score, 4),
                "reason_codes": "NETWORK_STAT_ANOMALY",
                "evidence_summary": (
                    f"bytes_in={int(row['bytes_in']):,}, bytes_out={int(row['bytes_out']):,}, "
                    f"duration={row['duration']}s"
                ),
                "model_version": MODEL_VERSION,
            }
        )

    return work, pd.DataFrame(alerts)