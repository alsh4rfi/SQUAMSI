"""Vercel serverless entry point for the AMSI Research Platform."""

import os
import shutil
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))

is_vercel = os.environ.get("VERCEL", "") == "1"

if is_vercel:
    tmp_root = Path("/tmp/arp")
    if not tmp_root.exists():
        tmp_root.mkdir(parents=True, exist_ok=True)
        (tmp_root / "data").mkdir(exist_ok=True)
        (tmp_root / "results").mkdir(exist_ok=True)
        (tmp_root / "results" / "platform").mkdir(parents=True, exist_ok=True)
        (tmp_root / "results" / "platform" / "evidence").mkdir(exist_ok=True)
        (tmp_root / "results" / "platform" / "reports").mkdir(exist_ok=True)

        for subdir in ["data", "config", "detection-rules", "results/amsi-research-output", "results/live"]:
            src = root / subdir
            dst = tmp_root / subdir
            if src.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                if src.is_dir():
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    shutil.copy2(src, dst)

    os.environ["ARP_ROOT"] = str(tmp_root)

from dashboard.app import create_app

app = create_app(auto_bootstrap=True)
