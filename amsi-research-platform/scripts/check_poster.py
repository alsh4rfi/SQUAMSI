#!/usr/bin/env python3
"""Check the poster PDF against the SQU poster guidelines.

Fails if any two text lines overlap, any text or image sits inside the
1 cm safe zone, or any text is smaller than 10 pt.
"""
import sys
from pathlib import Path

import pymupdf

ROOT = Path(__file__).resolve().parents[1]
PDF = ROOT / "reports" / "AMSI_FYP_Poster.pdf"
SAFE = 72 / 2.54          # 1 cm in points
MIN_PT = 10


def main():
    page = pymupdf.open(PDF)[0]
    W, H = page.rect.width, page.rect.height
    problems = []

    lines = []
    for block in page.get_text("dict")["blocks"]:
        if block["type"] == 1:                       # image
            r = pymupdf.Rect(block["bbox"])
            if r.x0 < SAFE or r.y0 < SAFE or r.x1 > W - SAFE or r.y1 > H - SAFE:
                problems.append(f"image in safe zone: {tuple(round(v) for v in r)}")
            continue
        for line in block["lines"]:
            spans = [s for s in line["spans"] if s["text"].strip()]
            if not spans:
                continue
            text = "".join(s["text"] for s in spans)
            size = min(s["size"] for s in spans)
            # tight glyph box: drop ascender/descender padding of the line box
            r = pymupdf.Rect(line["bbox"])
            pad = (r.height - max(s["size"] for s in spans)) / 2
            r = pymupdf.Rect(r.x0, r.y0 + max(pad, 0) + 0.5, r.x1, r.y1 - max(pad, 0) - 0.5)
            lines.append((r, text))
            if size < MIN_PT - 0.01:
                problems.append(f"{size:.1f} pt text: {text!r}")
            if r.x0 < SAFE - 0.5 or r.y0 < SAFE - 0.5 or r.x1 > W - SAFE + 0.5 or r.y1 > H - SAFE + 0.5:
                problems.append(f"text in safe zone: {text!r}")

    for i, (a, ta) in enumerate(lines):
        for b, tb in lines[i + 1:]:
            if a.intersects(b) and (a & b).get_area() > 0.5:
                problems.append(f"overlap: {ta!r} <> {tb!r}")

    print(f"{len(lines)} text lines checked on {W / SAFE:.1f} x {H / SAFE:.1f} cm page")
    for p in problems:
        print("FAIL", p)
    if problems:
        sys.exit(1)
    print("OK: no overlaps, nothing in the 1 cm safe zone, no text below 10 pt")


if __name__ == "__main__":
    main()
