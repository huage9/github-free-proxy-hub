#!/usr/bin/env python3
"""Build sing-box JSON and a conservative Xray/v2rayN Base64 URI subscription."""
import base64
import concurrent.futures
import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
OUT = ROOT / "docs" / "sing-box.json"
XRAY_OUT = ROOT / "docs" / "v2rayn.txt"
SUPPORTED = {"vless", "vmess", "trojan", "shadowsocks", "shadowsocksr",
             "hysteria", "hysteria2", "tuic", "anytls"}
MAX_NODES = int(CFG.get("max_publish_nodes", 1000))
FETCH_TIMEOUT = int(CFG.get("fetch_timeout_seconds", 30))


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "github-free-proxy-hub/2.0"})
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as response:
        return json.loads(response.read().decode("utf-8-sig"))


def is_node(item):
    if not isinstance(item, dict):
        return False
    typ = str(item.get("type", "")).lower()
    server, port = item.get("server"), item.get("server_port")
    return typ in SUPPORTED and isinstance(server, str) and bool(server.strip()) and isinstance(port, int) and 1 <= port <= 65535


def clean_tag(value, fallback):
    value = str(value or fallback).strip()
    value = re.sub(r"[^\w.\-\u4e00-\u9fff]+", "-", value, flags=re.UNICODE).strip("-")
    return value[:55] or fallback


def q(value):
    return urllib.parse.quote(str(value), safe="")


def xray_uri(node):
    """Return a share URI only when all relevant settings can be represented safely."""
    typ = node.get("type")
    host = node["server"]
    port = node["server_port"]
    tag = clean_tag(node.get("tag"), "proxy")
    transport = node.get("transport") or {}
    network = transport.get("type", "tcp")
    if network not in ("tcp", "ws", "grpc"):
        return None
    if node.get("multiplex") or node.get("detour") or node.get("plugin"):
        return None

    tls = node.get("tls") or {}
    params = {}
    if network == "ws":
        params["type"] = "ws"
        headers = transport.get("headers") or {}
        if headers.get("Host"):
            params["host"] = headers["Host"]
        if transport.get("path"):
            params["path"] = transport["path"]
    elif network == "grpc":
        params["type"] = "grpc"
        if transport.get("service_name"):
            params["serviceName"] = transport["service_name"]
        if transport.get("idle_timeout"):
            pass
    else:
        params["type"] = "tcp"

    if typ == "vless":
        ident = node.get("uuid")
        if not ident:
            return None
        flow = node.get("flow", "")
        if flow and flow != "xtls-rprx-vision":
            return None
        if flow:
            params["flow"] = flow
        reality = tls.get("reality") or {}
        if reality.get("enabled"):
            if not reality.get("public_key"):
                return None
            params.update({"security": "reality", "pbk": reality["public_key"]})
            if reality.get("short_id"):
                params["sid"] = reality["short_id"]
            fp = (tls.get("utls") or {}).get("fingerprint")
            if fp:
                params["fp"] = fp
        elif tls.get("enabled"):
            params["security"] = "tls"
            fp = (tls.get("utls") or {}).get("fingerprint")
            if fp:
                params["fp"] = fp
        else:
            params["security"] = "none"
        if tls.get("server_name"):
            params["sni"] = tls["server_name"]
        if tls.get("insecure"):
            params["allowInsecure"] = "1"
        query = urllib.parse.urlencode(params, doseq=True, quote_via=urllib.parse.quote)
        return f"vless://{q(ident)}@{host}:{port}?{query}#{q(tag)}"

    if typ == "vmess":
        ident = node.get("uuid")
        if not ident:
            return None
        if tls.get("reality", {}).get("enabled"):
            return None
        if network == "grpc":
            net, path = "grpc", transport.get("service_name", "")
        elif network == "ws":
            net, path = "ws", transport.get("path", "")
        else:
            net, path = "tcp", ""
        vm = {
            "v": "2", "ps": tag, "add": host, "port": str(port),
            "id": ident, "aid": str(node.get("alter_id", 0)),
            "scy": node.get("security", "auto"), "net": net,
            "type": "none", "host": "", "path": path,
            "tls": "tls" if tls.get("enabled") else "",
            "sni": tls.get("server_name", "")
        }
        if network == "ws":
            vm["host"] = (transport.get("headers") or {}).get("Host", "")
        return "vmess://" + base64.b64encode(json.dumps(vm, separators=(",", ":")).encode()).decode()

    if typ == "trojan":
        password = node.get("password")
        if not password or not tls.get("enabled"):
            return None
        if tls.get("reality", {}).get("enabled"):
            return None
        params["security"] = "tls"
        if tls.get("server_name"):
            params["sni"] = tls["server_name"]
        if tls.get("insecure"):
            params["allowInsecure"] = "1"
        query = urllib.parse.urlencode(params, doseq=True, quote_via=urllib.parse.quote)
        return f"trojan://{q(password)}@{host}:{port}?{query}#{q(tag)}"

    if typ == "shadowsocks":
        method, password = node.get("method"), node.get("password")
        if not method or password is None:
            return None
        userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        return f"ss://{userinfo}@{host}:{port}#{q(tag)}"

    # SSR, Hysteria/Hysteria2, TUIC and AnyTLS are not Xray-core share links.
    return None


def main():
    nodes, seen, stats = [], set(), []
    for source in CFG["sources"]:
        name, trust_label = source.get("name", source["url"]), source.get("quality", "public")
        try:
            data = fetch_json(source["url"])
            candidates = data.get("outbounds", []) if isinstance(data, dict) else []
            found, duplicates, invalid = 0, 0, 0
            for raw in candidates:
                if not is_node(raw):
                    invalid += 1
                    continue
                node = dict(raw)
                signature = json.dumps({k: v for k, v in node.items() if k != "tag"}, sort_keys=True, ensure_ascii=False)
                if signature in seen:
                    duplicates += 1
                    continue
                seen.add(signature)
                node["_source"], node["_quality"] = name, trust_label
                nodes.append(node)
                found += 1
            stats.append({"source": name, "quality_claim": trust_label, "found": found,
                          "duplicates": duplicates, "ignored_non_node_entries": invalid, "status": "ok"})
        except Exception as exc:
            stats.append({"source": name, "quality_claim": trust_label, "found": 0, "status": "error: " + str(exc)[:180]})

    output_nodes, used_tags, xray_uris = [], set(), []
    for i, node in enumerate(nodes[:MAX_NODES], 1):
        source, quality = node.pop("_source"), node.pop("_quality")
        tag = clean_tag(f"{source}-{node.get('tag')}", f"node-{i}")
        base, suffix = tag, 2
        while tag in used_tags:
            tag, suffix = f"{base}-{suffix}", suffix + 1
        used_tags.add(tag)
        node["tag"] = tag
        output_nodes.append(node)
        uri = xray_uri(node)
        if uri:
            xray_uris.append(uri)

    tags = [n["tag"] for n in output_nodes]
    if tags:
        output_nodes.extend([
            {"type": "urltest", "tag": "自动选择", "outbounds": tags, "url": "https://www.gstatic.com/generate_204",
             "interval": "3m", "tolerance": 80, "interrupt_exist_connections": False},
            {"type": "selector", "tag": "手动选择", "outbounds": ["自动选择"] + tags, "default": "自动选择",
             "interrupt_exist_connections": False}
        ])
    else:
        output_nodes.append({"type": "direct", "tag": "direct"})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"outbounds": output_nodes}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    XRAY_OUT.write_text(base64.b64encode("\n".join(xray_uris).encode()).decode() + "\n", encoding="utf-8")
    report = {
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": "upstream-curated feeds; no TCP-only proxy-validity claims",
        "sources": stats, "unique_candidates": len(nodes), "published": len(tags),
        "xray_share_links": len(xray_uris),
        "xray_excluded": len(tags) - len(xray_uris),
        "source_priority": "sources.json order; first source has priority",
        "client_validation": "Upstream tests may differ by country, ISP and client version. Xray output excludes unsupported protocols/settings."
    }
    (ROOT / "docs" / "status.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not tags:
        raise SystemExit("No proxy nodes were collected; refusing to publish an empty feed.")


if __name__ == "__main__":
    main()
