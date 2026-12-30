#!/usr/bin/env python3
"""Build a separate tested-node subscription, with Asia endpoints listed first."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs" / "tested-nodes.json"
OUTPUT = ROOT / "docs" / "sing-box-china-mobile.json"
STATUS = ROOT / "docs" / "china-mobile-status.json"

# Heuristic ordering only: this is not a Guangzhou China Mobile route test.
PRIORITY = [
    ("hong kong", 0), ("🇭🇰", 0), ("japan", 1), ("🇯🇵", 1),
    ("korea", 2), ("🇰🇷", 2), ("taiwan", 3), ("🇹🇼", 3),
    ("singapore", 4), ("🇸🇬", 4), ("thailand", 5), ("🇹🇭", 5),
    ("vietnam", 6), ("🇻🇳", 6), ("malaysia", 7), ("🇲🇾", 7),
    ("united states", 8), ("🇺🇸", 8),
]

def rank(node):
    tag = str(node.get("tag", "")).lower()
    for marker, value in PRIORITY:
        if marker in tag:
            return value, tag
    return 20, tag

def main():
    data = json.loads(SOURCE.read_text(encoding="utf-8"))
    nodes = []
    for original in data.get("outbounds", []):
        if original.get("_test", {}).get("result") != "pass":
            continue
        node = {k: v for k, v in original.items()
                if not k.startswith("_")}
        nodes.append(node)
    nodes.sort(key=rank)
    OUTPUT.write_text(json.dumps({"outbounds": nodes}, ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8")
    STATUS.write_text(json.dumps({
        "node_count": len(nodes),
        "source": "docs/tested-nodes.json",
        "filter": "sing-box HTTPS proxy test passed",
        "ordering": "Asia-first heuristic based on node tag/region; not Guangzhou China Mobile ISP testing",
        "updated_at_utc": __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc).isoformat()
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Built {OUTPUT} with {len(nodes)} tested nodes")

if __name__ == "__main__":
    main()
