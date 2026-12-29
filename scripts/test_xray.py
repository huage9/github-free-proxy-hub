#!/usr/bin/env python3
"""Validate the exact Xray-compatible nodes with Xray Core + SOCKS5 + HTTPS."""
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from build import xray_uri

ROOT = Path(__file__).resolve().parents[1]
NODES_PATH = ROOT / "docs" / "tested-nodes.json"
REPORT_PATH = ROOT / "docs" / "test-report.json"
XRAY_REPORT_PATH = ROOT / "docs" / "xray-test-report.json"
WORKERS = 8
STARTUP_WAIT = 1.0
TIMEOUT = 15
TEST_URLS = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
]

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def stream_settings(node):
    transport = node.get("transport") or {}
    network = transport.get("type", "tcp")
    stream = {"network": network}
    tls = node.get("tls") or {}
    reality = tls.get("reality") or {}
    if reality.get("enabled"):
        rs = {"serverName": tls.get("server_name", "")}
        utls = tls.get("utls") or {}
        if utls.get("fingerprint"):
            rs["fingerprint"] = utls["fingerprint"]
        if reality.get("public_key"):
            rs["publicKey"] = reality["public_key"]
        if reality.get("short_id"):
            rs["shortId"] = reality["short_id"]
        if reality.get("spider_x"):
            rs["spiderX"] = reality["spider_x"]
        stream["security"] = "reality"
        stream["realitySettings"] = rs
    elif tls.get("enabled"):
        ts = {}
        if tls.get("server_name"):
            ts["serverName"] = tls["server_name"]
        if tls.get("insecure"):
            ts["allowInsecure"] = True
        utls = tls.get("utls") or {}
        if utls.get("fingerprint"):
            ts["fingerprint"] = utls["fingerprint"]
        stream["security"] = "tls"
        stream["tlsSettings"] = ts
    else:
        stream["security"] = "none"

    if network == "ws":
        ws = {}
        if transport.get("path"):
            ws["path"] = transport["path"]
        headers = transport.get("headers") or {}
        if headers.get("Host"):
            ws["headers"] = {"Host": headers["Host"]}
        stream["wsSettings"] = ws
    elif network == "grpc":
        gs = {}
        if transport.get("service_name"):
            gs["serviceName"] = transport["service_name"]
        stream["grpcSettings"] = gs
    return stream

def outbound_for(node):
    typ = node.get("type")
    host, port = node["server"], node["server_port"]
    stream = stream_settings(node)
    if typ == "vless":
        user = {"id": node["uuid"], "encryption": node.get("encryption", "none")}
        if node.get("flow"):
            user["flow"] = node["flow"]
        return {"protocol": "vless", "settings": {"vnext": [
            {"address": host, "port": port, "users": [user]}
        ]}, "streamSettings": stream}
    if typ == "vmess":
        user = {"id": node["uuid"], "alterId": node.get("alter_id", 0),
                "security": node.get("security", "auto")}
        return {"protocol": "vmess", "settings": {"vnext": [
            {"address": host, "port": port, "users": [user]}
        ]}, "streamSettings": stream}
    if typ == "trojan":
        return {"protocol": "trojan", "settings": {"servers": [
            {"address": host, "port": port, "password": node["password"]}
        ]}, "streamSettings": stream}
    if typ == "shadowsocks":
        return {"protocol": "shadowsocks", "settings": {"servers": [
            {"address": host, "port": port, "method": node["method"],
             "password": node["password"]}
        ]}}
    return None

def test_one(node, xray):
    if not xray_uri(node):
        return False, "not exportable to Xray share URI"
    outbound = outbound_for(node)
    if not outbound:
        return False, "unsupported Xray outbound"
    port = free_port()
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}],
    }
    with tempfile.TemporaryDirectory(prefix="xray-check-") as tmp:
        cfg = Path(tmp) / "config.json"
        cfg.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        try:
            proc = subprocess.Popen([xray, "run", "-c", str(cfg)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        except Exception as exc:
            return False, "start error: " + str(exc)[:160]
        try:
            time.sleep(STARTUP_WAIT)
            if proc.poll() is not None:
                err = (proc.stderr.read() if proc.stderr else "")[-400:]
                return False, "Xray exited: " + err.replace("\n", " ")
            for url in TEST_URLS:
                try:
                    result = subprocess.run(
                        ["curl", "--silent", "--show-error", "--output", "/dev/null",
                         "--write-out", "%{http_code}", "--proxy",
                         f"socks5h://127.0.0.1:{port}", "--connect-timeout", "6",
                         "--max-time", str(TIMEOUT), url],
                        capture_output=True, text=True, timeout=TIMEOUT + 2)
                    if result.returncode == 0 and result.stdout.strip() in ("200", "204"):
                        return True, "HTTP " + result.stdout.strip()
                except subprocess.TimeoutExpired:
                    pass
            return False, "Xray HTTPS proxy request failed"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

def main():
    xray = shutil.which("xray")
    if not xray:
        raise SystemExit("xray executable not found")
    data = json.loads(NODES_PATH.read_text(encoding="utf-8"))
    nodes = data.get("outbounds", [])
    passed, failures, failure_samples = 0, {}, []
    eligible = [n for n in nodes if xray_uri(n)]
    if not eligible:
        raise SystemExit("No Xray-exportable candidates")
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(test_one, node, xray): node for node in eligible}
        for future in concurrent.futures.as_completed(futures):
            node = futures[future]
            try:
                ok, detail = future.result()
            except Exception as exc:
                ok, detail = False, str(exc)[:180]
            node["_xray_test"] = {"result": "pass" if ok else "fail", "detail": detail}
            if ok:
                passed += 1
            else:
                key = detail.split(":")[0][:100]
                failures[key] = failures.get(key, 0) + 1
                if len(failure_samples) < 8:
                    failure_samples.append({"tag": node.get("tag", "unknown"), "type": node.get("type"), "detail": detail[:500]})

    NODES_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = {
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": "Xray Core local SOCKS inbound + HTTPS request through each Xray-exportable outbound",
        "eligible": len(eligible), "passed": passed, "failed": len(eligible) - passed,
        "concurrency": WORKERS, "failure_categories": failures, "failure_samples": failure_samples, "test_urls": TEST_URLS,
        "regional_note": "This test runs from GitHub-hosted runner only; it does not prove reachability from Guangzhou or any specific ISP."
    }
    XRAY_REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    base = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    base["xray_core_test"] = report
    REPORT_PATH.write_text(json.dumps(base, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if passed == 0:
        raise SystemExit("Zero nodes passed Xray Core end-to-end tests; refusing to publish Xray subscription")

if __name__ == "__main__":
    main()
