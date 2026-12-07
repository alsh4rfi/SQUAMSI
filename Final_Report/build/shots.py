"""Capture dashboard screenshots for Chapter 5 (requires the dashboard on 127.0.0.1:5000)."""
from pathlib import Path
from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent.parent / "figures"
PAGES = {
    "shot_overview": "/",
    "shot_detections": "/detections",
    "shot_statistics": "/statistics",
    "shot_correlation": "/correlation",
    "shot_rules": "/rules",
    "shot_telemetry": "/telemetry",
}

with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1440, "height": 860}, device_scale_factor=1.5)
    for name, path in PAGES.items():
        pg.goto("http://127.0.0.1:5000" + path, wait_until="networkidle")
        pg.wait_for_timeout(1500)
        pg.screenshot(path=str(OUT / f"{name}.png"))
        print("saved", name)
    b.close()
