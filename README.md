# Cybersecurity Threat Detection System 🛡️🔍

An offline, read-only **Cybersecurity Threat Detection System** built with **Python, Pandas, NumPy, Scikit-learn, Plotly, and Streamlit**. Designed for defensive analytics and educational SOC triage on authorized authentication logs and network flow datasets.

## Features
- **Dual Dataset Ingestion & Validation:** Upload authorized CSV files or generate built-in synthetic **Login Logs** and **Network Flow Logs** with automatic deduplication, timestamp validation, and row-count profiling.
- **Rule-Based Login Detector:** Identifies repeated failed login bursts and **success-after-failure** sequences within configurable thresholds and rolling time windows (`REPEATED_FAILURES`, `SUCCESS_AFTER_FAILURE`).
- **ML Network Anomaly Detection:** Uses `StandardScaler`, log-transformed byte/packet features, and a deterministic **Scikit-learn `IsolationForest`** model to flag unusual network traffic with numeric anomaly scores.
- **Privacy Masking:** Automatically masks user IDs and IP addresses (e.g., `192.168.1.***`, `u****7`) in alert displays and sanitized CSV exports.
- **Interactive SOC Dashboard:** Dark Cyber Command Obsidian UI featuring KPI cards, hourly login trend charts, bytes-in vs. bytes-out anomaly scatter plots, severity/detector filters, and one-click sanitized CSV export.

## Responsible-Use Notice
This MVP is **strictly read-only** and intended for offline analysis of **synthetic, public/licensed, or explicitly authorized datasets**. Alerts are investigative leads for human review, not proof of compromise. It does not perform live packet capture, scanning, or automatic account blocking.

## Tech Stack
- **Python 3.10+**
- **Pandas & NumPy** (CSV validation, feature engineering & log transforms)
- **Scikit-learn** (`StandardScaler` & `IsolationForest`)
- **Plotly** (Interactive login trends & network anomaly visualizations)
- **Streamlit** (SOC triage dashboard UI)
- **Pytest** (Masking, login rule & anomaly reproducibility tests)

## How to Run

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run automated tests
```bash
python -m pytest
```

### 3. Launch the dashboard
```bash
streamlit run app.py
```

## Project Structure
- `app.py` — Streamlit SOC triage dashboard & interactive charts
- `src/` — Modular backend (`config.py`, `ingestion.py`, `login_rules.py`, `network_model.py`, `alert_engine.py`)
- `tests/test_threat_detection.py` — Pytest test suite