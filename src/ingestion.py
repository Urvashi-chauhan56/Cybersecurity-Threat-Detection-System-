from datetime import datetime, timedelta
from pathlib import Path
import numpy as np
import pandas as pd

from src.config import SAMPLE_LOGIN_PATH, SAMPLE_NETWORK_PATH


def mask_identifier(value: str) -> str:
    """Mask IP addresses and user IDs for privacy-safe display and export."""
    text = str(value or "").strip()
    if not text:
        return "***"
    if "." in text and len(text.split(".")) == 4:
        parts = text.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.***"
    if len(text) <= 2:
        return text[0] + "*"
    return f"{text[0]}{'*' * max(2, len(text) - 2)}{text[-1]}"


def generate_sample_login_logs(
    output_path: Path | str = SAMPLE_LOGIN_PATH, n_rows: int = 240, seed: int = 42
) -> Path:
    rng = np.random.default_rng(seed)
    base_time = datetime(2026, 12, 1, 8, 0, 0)
    users = [f"user_{i:02d}" for i in range(1, 21)]
    ips = [f"192.168.1.{i}" for i in range(10, 45)]
    devices = ["laptop_win", "macbook_pro", "android_app", "linux_cli"]

    rows = []
    for i in range(1, n_rows + 1):
        ts = base_time + timedelta(minutes=int(rng.integers(0, 60 * 48)))
        rows.append(
            {
                "event_id": f"LOG-{i:04d}",
                "timestamp": ts.isoformat(),
                "user_id": str(rng.choice(users)),
                "source_ip": str(rng.choice(ips)),
                "status": str(rng.choice(["success", "failed"], p=[0.84, 0.16])),
                "device_id": str(rng.choice(devices)),
            }
        )

    # Inject realistic brute-force / repeated failure burst + success after failure
    burst_ip = "203.0.113.55"
    burst_user = "user_07"
    burst_start = base_time + timedelta(hours=14)
    for j in range(6):
        rows.append(
            {
                "event_id": f"LOG-B{j+1:02d}",
                "timestamp": (burst_start + timedelta(minutes=j * 2)).isoformat(),
                "user_id": burst_user,
                "source_ip": burst_ip,
                "status": "failed" if j < 5 else "success",
                "device_id": "unknown_client",
            }
        )

    df = pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    return path


def generate_sample_network_logs(
    output_path: Path | str = SAMPLE_NETWORK_PATH, n_rows: int = 260, seed: int = 42
) -> Path:
    rng = np.random.default_rng(seed)
    base_time = datetime(2026, 12, 1, 8, 0, 0)
    protocols = ["TCP", "UDP", "HTTPS", "DNS"]

    rows = []
    for i in range(1, n_rows + 1):
        ts = base_time + timedelta(minutes=int(rng.integers(0, 60 * 48)))
        is_anomaly = rng.random() < 0.06
        if is_anomaly:
            duration = float(np.round(rng.uniform(45, 220), 2))
            bytes_in = int(rng.integers(80000, 320000))
            bytes_out = int(rng.integers(120000, 480000))
            packets_in = int(rng.integers(700, 2600))
            packets_out = int(rng.integers(900, 3100))
        else:
            duration = float(np.round(rng.exponential(4.5) + 0.2, 2))
            bytes_in = int(np.clip(rng.normal(8500, 3200), 300, 25000))
            bytes_out = int(np.clip(rng.normal(4200, 1800), 200, 15000))
            packets_in = int(np.clip(rng.normal(35, 14), 2, 120))
            packets_out = int(np.clip(rng.normal(28, 12), 2, 100))

        rows.append(
            {
                "flow_id": f"FLW-{i:04d}",
                "timestamp": ts.isoformat(),
                "source_ip": f"10.0.0.{int(rng.integers(2, 60))}",
                "protocol": str(rng.choice(protocols)),
                "duration": duration,
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "packets_in": packets_in,
                "packets_out": packets_out,
            }
        )

    df = pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    return path


def load_and_validate_csv(source, required_cols: list[str]) -> tuple[pd.DataFrame, dict]:
    df = pd.read_csv(source)
    df.columns = [str(c).strip().lower() for c in df.columns]
    missing = [c for c in required_cols if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(missing)}")

    raw_rows = len(df)
    dupes = int(df.duplicated().sum())
    df = df.drop_duplicates().copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    bad_ts = int(df["timestamp"].isna().sum())
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)

    report = {
        "raw_rows": raw_rows,
        "valid_rows": len(df),
        "duplicates_removed": dupes,
        "invalid_timestamps": bad_ts,
        "missing_cells": int(df.isna().sum().sum()),
    }
    return df, report