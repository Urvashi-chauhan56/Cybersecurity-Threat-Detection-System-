from datetime import datetime, timedelta
import pandas as pd

from src.ingestion import generate_sample_network_logs, load_and_validate_csv, mask_identifier
from src.login_rules import detect_login_threats
from src.network_model import detect_network_anomalies
from src.config import REQUIRED_NETWORK_COLS


def test_mask_identifier():
    assert mask_identifier("192.168.1.42") == "192.168.1.***"
    assert mask_identifier("user_07").startswith("u")
    assert mask_identifier("user_07").endswith("7")


def test_login_rule_repeated_failures_and_success_after_failure():
    t0 = datetime(2026, 12, 1, 10, 0, 0)
    df = pd.DataFrame(
        [
            {"timestamp": t0, "user_id": "alice", "source_ip": "10.0.0.5", "status": "failed"},
            {"timestamp": t0 + timedelta(minutes=2), "user_id": "alice", "source_ip": "10.0.0.5", "status": "failed"},
            {"timestamp": t0 + timedelta(minutes=4), "user_id": "alice", "source_ip": "10.0.0.5", "status": "failed"},
            {"timestamp": t0 + timedelta(minutes=5), "user_id": "alice", "source_ip": "10.0.0.5", "status": "success"},
        ]
    )
    alerts = detect_login_threats(df, failure_threshold=3, window_minutes=15)
    assert len(alerts) == 1
    assert alerts.iloc[0]["severity"] == "High"
    assert "SUCCESS_AFTER_FAILURE" in alerts.iloc[0]["reason_codes"]


def test_network_anomaly_reproducibility(tmp_path):
    csv_path = generate_sample_network_logs(tmp_path / "net.csv", n_rows=100, seed=42)
    df, rep = load_and_validate_csv(csv_path, REQUIRED_NETWORK_COLS)
    assert rep["valid_rows"] == 100

    _, alerts1 = detect_network_anomalies(df, contamination=0.06, random_state=42)
    _, alerts2 = detect_network_anomalies(df, contamination=0.06, random_state=42)
    assert len(alerts1) == len(alerts2)
    assert not alerts1.empty