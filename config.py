import os
from pathlib import Path

APP_NAME = "Kripto"
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = DATA_DIR / "kriptografi.db"

DONGLE_FILE = ".kriptografi.key"
POW_DIFFICULTY = 4          

REQUIRE_BIOMETRIC = os.environ.get("KRIPTOGRAFI_SKIP_BIOMETRIC") != "1"
