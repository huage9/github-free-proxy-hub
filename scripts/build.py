#!/usr/bin/env python3
"""Build a conservative sing-box feed from upstreams that publish curated/tested nodes.

Important: this runner does not claim that a TCP port-open check proves proxy usability.
Upstream quality labels are retained in node tags, and the user's own client urltest is
the final latency/connectivity check from the user's network.
"""
import concurrent.futures
import json
import re
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
OUT = ROOT / "docs" / "sing-box.json"
SUPPORTED = {"vless", "vmess", "trojan", "shadowsocks", "shadowsocksr",
             "hysteria", "hysteria2", "tuic", "anytls"}
MAX_NODES = int(CFG.get("max_publish_nodes", 1000))
FETCH_TIMEOUT = int(CFG.get("fetch_timeout_seconds", 30))


def fetch_json(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "github-free-proxy-hub/2.0"})
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as response:
        return json.loads(response.read().decode("utf-8-sig"))


def is_node(item):
    if not isinstance(item, dict):
        return False
    typ = str(item.get("type", "")).lower()
    if typ not in SUPPORTED:
        return False
    server = item.get("server")
    port = item.get("server_port")
    return (isinstance(server, str) and bool(server.strip())
            and isinstance(port, int) and 1 <= port <= 65535)


def clean_tag(value, fallback):
    value = str(value or fallback).strip()
    value = re.sub(r"[^\w.\-\u4e00-\u9fff]+", "-", value,
                   flags=re.UNICODE).strip("-")
    return value[:55] or fallback


def main():
    nodes, seen = [], set()
    stats = []
    for source in CFG["sources"]:
        name = source.get("name", source["url"])
        trust_label = source.get("quality", "public")
        try:
            data = fetch_json(source["url"])
            candidates = data.get("outbounds", []) if isinstance(data, dict) else []
            found, duplicates, invalid = 0, 0, 0
            for raw in candidates:
                if not is_node(raw):
                    invalid += 1
                    continue
                node = dict(raw)
                signature = json.dumps(
                    {k: v for k, v in node.items() if k != "tag"},
                    sort_keys=True, ensure_ascii=False)
                if signature in seen:
                    duplicates += 1
                    continue
                seen.add(signature)
                node["_source"] = name
                node["_quality"] = trust_label
                nodes.append(node)
                found += 1
            stats.append({
                "source": name, "quality_claim": trust_label,
                "found": found, "duplicates": duplicates,
                "ignored_non_node_entries": invalid, "status": "ok"
            })
        except Exception as exc:
            stats.append({
                "source": name, "quality_claim": trust_label,
                "found": 0, "status": "error: " + str(exc)[:180]
            })

    # Source order is intentional: independently tested/recommended feed first.
    # Do not pretend a TCP port-open test verifies TLS, authentication or proxy traffic.
    output_nodes, used_tags = [], set()
    for i, node in enumerate(nodes[:MAX_NODES], 1):
        source = node.pop("_source")
        quality = node.pop("_quality")
        original = clean_tag(node.get("tag"), f"node-{i}")
        tag = clean_tag(f"{source}-{original}", f"node-{i}")
        base, suffix = tag, 2
        while tag in used_tags:
            tag = f"{base}-{suffix}"
            suffix += 1
        used_tags.add(tag)
        node["tag"] = tag
        output_nodes.append(node)

    tags = [n["tag"] for n in output_nodes]
    if tags:
        output_nodes.extend([
            {"type": "urltest", "tag": "自动选择", "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204",
             "interval": "3m", "tolerance": 80,
             "interrupt_exist_connections": False},
            {"type": "selector", "tag": "手动选择",
             "outbounds": ["自动选择"] + tags,
             "default": "自动选择",
             "interrupt_exist_connections": False}
        ])
    else:
        output_nodes.append({"type": "direct", "tag": "direct"})

    result = {"outbounds": output_nodes}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    report = {
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": "upstream-curated feeds; no TCP-only proxy-validity claims",
        "sources": stats,
        "unique_candidates": len(nodes),
        "published": len(tags),
        "source_priority": "sources.json order; first source has priority",
        "client_validation": (
            "Use the 自动选择 urltest group from your own network. "
            "Upstream tests may differ by country, ISP and client version."
        )
    }
    (ROOT / "docs" / "status.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not tags:
        raise SystemExit("No proxy nodes were collected; refusing to publish an empty feed.")


if __name__ == "__main__":
    main()
