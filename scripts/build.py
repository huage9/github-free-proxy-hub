#!/usr/bin/env python3
"""Aggregate public sing-box feeds into a tested, auto-selecting subscription."""
import concurrent.futures
import json
import re
import socket
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
OUT = ROOT / "docs" / "sing-box.json"
SUPPORTED = {"vless", "vmess", "trojan", "shadowsocks", "shadowsocksr", "hysteria", "hysteria2", "tuic", "anytls"}
TCP_TYPES = {"vless", "vmess", "trojan", "shadowsocks", "shadowsocksr", "anytls"}
GROUP_TYPES = {"selector", "urltest", "direct", "block", "dns", "wireguard"}
TIMEOUT = float(CFG.get("tcp_test_timeout_seconds", 3))
MAX_WORKERS = int(CFG.get("max_workers", 120))
MAX_NODES = int(CFG.get("max_publish_nodes", 1200))

def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "github-free-proxy-hub/1.0"})
    with urllib.request.urlopen(req, timeout=25) as response:
        return json.loads(response.read().decode("utf-8-sig"))

def is_node(item):
    if not isinstance(item, dict):
        return False
    typ = str(item.get("type", "")).lower()
    if typ not in SUPPORTED or typ in GROUP_TYPES:
        return False
    server = item.get("server")
    port = item.get("server_port")
    return isinstance(server, str) and bool(server.strip()) and isinstance(port, int) and 1 <= port <= 65535

def tcp_check(item):
    try:
        with socket.create_connection((item["server"], item["server_port"]), timeout=TIMEOUT):
            return True
    except (OSError, ValueError, TypeError):
        return False

def clean_tag(value, fallback):
    value = str(value or fallback).strip()
    value = re.sub(r"[^\w.\-\u4e00-\u9fff]+", "-", value, flags=re.UNICODE).strip("-")
    return (value[:70] or fallback)

def main():
    nodes, seen = [], set()
    stats = []
    for source in CFG["sources"]:
        name = source.get("name", source["url"])
        try:
            data = fetch_json(source["url"])
            candidates = data.get("outbounds", []) if isinstance(data, dict) else []
            found = 0
            for raw in candidates:
                if not is_node(raw):
                    continue
                node = dict(raw)
                node.pop("detour", None) if node.get("detour") in GROUP_TYPES else None
                signature = json.dumps({k:v for k,v in node.items() if k != "tag"}, sort_keys=True, ensure_ascii=False)
                if signature in seen:
                    continue
                seen.add(signature)
                node["_source"] = name
                nodes.append(node)
                found += 1
            stats.append({"source": name, "found": found, "status": "ok"})
        except Exception as exc:
            stats.append({"source": name, "found": 0, "status": "error: " + str(exc)[:180]})

    tcp_nodes = [n for n in nodes if n["type"] in TCP_TYPES]
    udp_nodes = [n for n in nodes if n["type"] not in TCP_TYPES]
    good = []
    if tcp_nodes:
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            results = pool.map(tcp_check, tcp_nodes)
            good.extend(n for n, ok in zip(tcp_nodes, results) if ok)
    # UDP-based protocols cannot be truthfully checked with a TCP socket probe.
    # Keep them for sing-box urltest to perform protocol-level checks in the client.
    good.extend(udp_nodes)

    output_nodes = []
    used_tags = set()
    for i, node in enumerate(good[:MAX_NODES], 1):
        node.pop("_source", None)
        tag = clean_tag(node.get("tag"), f"node-{i}")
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
             "url": "https://www.gstatic.com/generate_204", "interval": "5m",
             "tolerance": 50, "interrupt_exist_connections": False},
            {"type": "selector", "tag": "手动选择", "outbounds": ["自动选择"] + tags,
             "default": "自动选择", "interrupt_exist_connections": False}
        ])
    else:
        output_nodes.append({"type": "direct", "tag": "direct"})

    result = {"outbounds": output_nodes}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = {
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sources": stats,
        "unique_candidates": len(nodes),
        "tcp_checked": len(tcp_nodes),
        "published": len(tags),
        "tcp_reachable": sum(1 for n in good if n["type"] in TCP_TYPES),
        "udp_not_tcp_probed": len(udp_nodes)
    }
    (ROOT / "docs" / "status.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not tags:
        raise SystemExit("No usable nodes were collected; generated empty fallback config.")

if __name__ == "__main__":
    main()
