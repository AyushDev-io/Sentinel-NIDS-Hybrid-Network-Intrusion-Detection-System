"""Dataset acquisition, integrity verification, and raw CSV loading utilities."""

from __future__ import annotations

import hashlib
import time
import urllib.request
from pathlib import Path

import pandas as pd

DATASET_NAME = "CIC-DDoS2019 (Public Mirror: baalajimaestro/CICDDoS2019)"
DATASET_FILES = {
    "train_day_udplag": {
        "filename": "01-12_UDPLag.csv",
        "url": "https://huggingface.co/datasets/baalajimaestro/CICDDoS2019/resolve/main/01-12/UDPLag.csv",
        "size": 157_968_770,
        "sha256": "f67708a8462509932759ffed7eb92dca0f423267609d1be38a461708d4ea5b7e",
        "day": "01-12",
    },
    "test_day_portmap": {
        "filename": "03-11_Portmap.csv",
        "url": "https://huggingface.co/datasets/baalajimaestro/CICDDoS2019/resolve/main/03-11/Portmap.csv",
        "size": 78_611_080,
        "sha256": "d0148da21f3c645b32b21b59386721eddd497a16e3de4e2950391e575fca2e28",
        "day": "03-11",
    },
}

# Only load columns required for Phase 1-compatible time-window aggregation and evaluation.
FLOW_USECOLS = [
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Label",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_with_resume(url: str, dest: Path, expected_sha256: str, max_retries: int = 3) -> Path:
    """Download a file with HTTP Range resume support and SHA-256 verification."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and sha256_file(dest) == expected_sha256:
        return dest

    part = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(1, max_retries + 1):
        try:
            existing = part.stat().st_size if part.exists() else 0
            headers = {"User-Agent": "Mozilla/5.0"}
            if existing > 0:
                headers["Range"] = f"bytes={existing}-"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=60) as resp:
                mode = "ab" if resp.status == 206 else "wb"
                with part.open(mode) as f:
                    while True:
                        chunk = resp.read(1024 * 512)
                        if not chunk:
                            break
                        f.write(chunk)
            actual = sha256_file(part)
            if actual != expected_sha256:
                part.unlink(missing_ok=True)
                raise ValueError(f"SHA-256 mismatch for {dest.name}: {actual} != {expected_sha256}")
            part.replace(dest)
            return dest
        except Exception:
            if attempt == max_retries:
                raise
            time.sleep(2 * attempt)
    return dest


def acquire_dataset(raw_dir: Path) -> dict[str, Path]:
    """Ensure selected CIC-DDoS2019 CSV files exist in raw_dir and pass SHA-256 checks."""
    paths: dict[str, Path] = {}
    for key, meta in DATASET_FILES.items():
        dest = raw_dir / meta["filename"]
        download_with_resume(meta["url"], dest, meta["sha256"])
        paths[key] = dest
    return paths


def load_raw_flow_csv(csv_path: Path) -> pd.DataFrame:
    """Load a raw CIC flow CSV, stripping header whitespace and selecting compatible columns."""
    df = pd.read_csv(
        csv_path,
        usecols=lambda c: c.strip() in FLOW_USECOLS,
        low_memory=False,
    )
    df.columns = [c.strip() for c in df.columns]
    return df


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    downloaded = acquire_dataset(root / "data" / "raw")
    for k, p in downloaded.items():
        print(f"{k}: {p} ({p.stat().st_size:,} bytes, sha256={sha256_file(p)})")
