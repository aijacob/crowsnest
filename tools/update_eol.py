"""Refresh crowsnest/data/eol.json from https://endoflife.date (data under the MIT license).

    python tools/update_eol.py
"""

import json
import urllib.request
from datetime import date
from pathlib import Path

# The name a server announces, the page on endoflife.date, and what to call it.
PRODUCTS = {
    "php": ("php", "PHP"), "nginx": ("nginx", "nginx"), "apache": ("apache-http-server", "Apache HTTP Server"),
    "openssl": ("openssl", "OpenSSL"), "python": ("python", "Python"),
}
OUT = Path(__file__).parent.parent / "crowsnest" / "data" / "eol.json"


def main() -> None:
    products = {}
    for banner, (page, name) in PRODUCTS.items():
        with urllib.request.urlopen(f"https://endoflife.date/api/{page}.json", timeout=30) as resp:
            cycles = json.load(resp)
        lines = {str(c["cycle"]): c["eol"] for c in cycles if isinstance(c["eol"], str)}
        if not lines:
            raise SystemExit(f"{page}: no dates, not writing anything")
        products[banner] = {"name": name, "lines": lines}
    doc = {"source": "https://endoflife.date (MIT)", "updated": date.today().isoformat(), "products": products}
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
