#!/usr/bin/env python3
"""End-to-end proxy validation using sing-box + curl through a local SOCKS listener."""
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
OUT = ROOT / "docs" / "tested-nodes.json"
SUPPORTED = {"vless", "vmess", "trojan", "shadowsocks", "shadowsocksr",
             "hysteria", "hysteria2", "tuic", "anytls"}
MAX_PER_SOURCE = int(CFG.get("max_test_per_source", 150))
WORKERS = int(CFG.get("test_concurrency", 16))
STARTUP_WAIT = 0.8
PROXY_TIMEOUT = 12
TEST_URLS = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
]

def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "github-free-proxy-hub/3.0"})
    with urllib.request.urlopen(req, timeout=30) as response:
        return json.loads(response.read().decode("utf-8-sig"))

def valid_node(item):
    if not isinstance(item, dict):
        return False
    typ = str(item.get("type", "")).lower()
    return (typ in SUPPORTED and isinstance(item.get("server"), str)
            and bool(item["server"].strip()) and isinstance(item.get("server_port"), int)
            and 1 <= item["server_port"] <= 65535)

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def test_one(item, sing_box):
    node = dict(item)
    tag = node.pop("tag", "candidate")
    source = node.pop("_source", None)
    quality = node.pop("_quality", None)
    node.pop("_test", None)
    node["tag"] = "candidate"
    port = free_port()
    config = {
        "log": {"level": "error"},
        "inbounds": [{"type": "mixed", "tag": "local-in", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [node, {"type": "direct", "tag": "direct"}],
        "route": {"final": "candidate"}
    }
    with tempfile.TemporaryDirectory(prefix="proxy-check-") as tmp:
        config_path = Path(tmp) / "config.json"
        config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        try:
            proc = subprocess.Popen([sing_box, "run", "-c", str(config_path)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        except Exception as exc:
            return None, f"start error: {exc}"
        try:
            time.sleep(STARTUP_WAIT)
            if proc.poll() is not None:
                err = (proc.stderr.read() if proc.stderr else "")[-500:]
                return None, "sing-box exited: " + err.replace("\n", " ")
            for url in TEST_URLS:
                try:
                    result = subprocess.run(
                        ["curl", "--silent", "--show-error", "--output", "/dev/null",
                         "--write-out", "%{http_code}", "--proxy", f"socks5h://127.0.0.1:{port}",
                         "--connect-timeout", "5", "--max-time", str(PROXY_TIMEOUT), url],
                        capture_output=True, text=True, timeout=PROXY_TIMEOUT + 2
                    )
                    code = result.stdout.strip()
                    if result.returncode == 0 and code in ("200", "204"):
                        node["tag"] = tag
                        if source is not None:
                            node["_source"] = source
                        if quality is not None:
                            node["_quality"] = quality
                        return node, f"HTTP {code} via {url}"
                except subprocess.TimeoutExpired:
                    continue
            return None, "proxy HTTPS request failed"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

def main():
    sing_box = shutil.which("sing-box")
    if not sing_box:
        raise SystemExit("sing-box executable not found")
    candidates, seen, source_stats = [], set(), []
    for source in CFG["sources"]:
        name = source.get("name", source["url"])
        try:
            data = fetch_json(source["url"])
            raw_nodes = data.get("outbounds", []) if isinstance(data, dict) else []
            accepted, invalid, duplicate = 0, 0, 0
            for raw in raw_nodes:
                if not valid_node(raw):
                    invalid += 1
                    continue
                signature = json.dumps({k:v for k,v in raw.items() if k != "tag"},
                                       sort_keys=True, ensure_ascii=False)
                if signature in seen:
                    duplicate += 1
                    continue
                seen.add(signature)
                if accepted >= MAX_PER_SOURCE:
                    continue
                node = dict(raw)
                node["_source"] = name
                node["_quality"] = source.get("quality", "public feed; independently tested")
                candidates.append(node)
                accepted += 1
            source_stats.append({"source": name, "candidates_selected": accepted,
                                 "duplicates": duplicate, "invalid": invalid, "fetch": "ok"})
        except Exception as exc:
            source_stats.append({"source": name, "candidates_selected": 0,
                                 "fetch": "error: " + str(exc)[:180]})
    if not candidates:
        raise SystemExit("No valid candidates fetched; refusing to replace subscription")

    passed, failures = [], {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(test_one, node, sing_box): node for node in candidates}
        for future in concurrent.futures.as_completed(futures):
            original = futures[future]
            try:
                node, reason = future.result()
            except Exception as exc:
                node, reason = None, str(exc)
            if node:
                node["_test"] = {"result": "pass", "detail": reason,
                                 "tested_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                passed.append(node)
            else:
                key = reason.split(":")[0][:100]
                failures[key] = failures.get(key, 0) + 1

    # Keep source priority stable; successful nodes from the first feed remain first.
    source_order = {s.get("name", s["url"]): i for i, s in enumerate(CFG["sources"])}
    passed.sort(key=lambda n: (source_order.get(n.get("_source"), 999), n.get("tag", "")))
    if not passed:
        raise SystemExit("Zero nodes passed end-to-end proxy tests; refusing to publish")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"outbounds": passed}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = {
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": "sing-box process + SOCKS5 + HTTPS GET through each proxy; TCP-only checks are not accepted",
        "candidate_count": len(candidates), "passed": len(passed),
        "failed": len(candidates) - len(passed), "concurrency": WORKERS,
        "sources": source_stats, "failure_categories": failures,
        "test_urls": TEST_URLS,
        "regional_note": "GitHub-hosted runner tests only establish reachability from GitHub's network. Guangzhou ISP/device verification is still required."
    }
    (ROOT / "docs" / "test-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
