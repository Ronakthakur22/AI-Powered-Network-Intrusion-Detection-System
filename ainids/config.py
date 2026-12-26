"""Paths and constants shared by the whole Python package."""
import os
from pathlib import Path

IS_WINDOWS = os.name == "nt"
ROOT = Path(__file__).resolve().parents[1]

# The engine is found in build/ (you compiled it) or bin/ (the prebuilt Windows .exe that ships with the project).
_EXE = "nids_engine.exe" if IS_WINDOWS else "nids_engine"
_CANDIDATES = [ROOT / "build" / _EXE, ROOT / "bin" / _EXE]
ENGINE = next((p for p in _CANDIDATES if p.exists()), _CANDIDATES[0])
DATA_DIR = ROOT / "data"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "reports"
RULES_FILE = ROOT / "rules" / "custom.rules"
DB_PATH = DATA_DIR / "nids.db"

# The 22 flow features. The C++ engine produces exactly these names (same names as the
# CIC-IDS2017 dataset columns), in this order. If you change one list, change the other.
FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Max", "Flow IAT Min",
    "SYN Flag Count", "FIN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
]

BENIGN = "BENIGN"
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

for _d in (DATA_DIR, MODEL_DIR, REPORT_DIR):
    _d.mkdir(parents=True, exist_ok=True)
