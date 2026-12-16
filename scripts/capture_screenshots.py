#!/usr/bin/env python3
"""Optional local helper to capture UI screenshots using Playwright on Windows/macOS/Linux."""
from pathlib import Path
import sys

VIEWS = ["overview", "events", "alerts", "graph", "mitre", "threat-intel", "investigations", "rule-lab", "ml", "settings"]


def main() -> None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Install Playwright locally: pip install playwright && playwright install chromium")
        sys.exit(1)

    out_dir = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
    out_dir.mkdir(parents=True, exist_ok=True)
    base_url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        for view in VIEWS:
            page.goto(f"{base_url}/#{view}", wait_until="networkidle")
            page.wait_for_timeout(1200)
            out_path = out_dir / f"{view}.png"
            page.screenshot(path=str(out_path), full_page=False)
            print(f"Saved {out_path}")
        browser.close()


if __name__ == "__main__":
    main()
