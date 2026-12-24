from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

SAMPLE_LOGIN_PATH = DATA_DIR / "sample_login_logs.csv"
SAMPLE_NETWORK_PATH = DATA_DIR / "sample_network_logs.csv"

MODEL_VERSION = "iso-forest-v1.0"
DEFAULT_SEED = 42

REQUIRED_LOGIN_COLS = ["timestamp", "user_id", "source_ip", "status"]
REQUIRED_NETWORK_COLS = ["timestamp", "duration", "bytes_in", "bytes_out", "packets_in", "packets_out"]