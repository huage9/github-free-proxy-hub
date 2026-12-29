#!/usr/bin/env python3
"""Re-test cloud-Xray-passed nodes: raw TCP reachability plus Xray HTTPS."""
import concurrent.futures, csv, json, shutil, socket, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from test_xray import test_one, xray_uri

SOURCE = ROOT / "docs" / "tested-nodes.json"
WORKERS, TCP_TIMEOUT = 8, 8

def tcp_test(host, port):
    try:
        with socket.create_connection((host, int(port)), timeout=TCP_TIMEOUT):
            return True, "connected"
    except Exception as exc:
        return False, str(exc)[:240]

def main():
    data = json.loads(SOURCE.read_text(encoding="utf-8"))
    nodes = [n for n in data.get("outbounds", [])
             if n.get("_xray_test", {}).get("result") == "pass" and xray_uri(n)]
    if not nodes:
        raise SystemExit("No cloud-Xray-passed Xray-compatible nodes found")
    xray = shutil.which("xray")
    if not xray:
        raise SystemExit("xray executable not found")
    rows = [None] * len(nodes)
    def run(node):
        host, port = node.get("server"), node.get("server_port")
        tcp_ok, tcp_detail = tcp_test(host, port)
        try:
            xray_ok, xray_detail = test_one(node, xray)
        except Exception as exc:
            xray_ok, xray_detail = False, str(exc)[:240]
        classification = ("cloud_and_tcp_and_xray_pass" if tcp_ok and xray_ok else
                          "cloud_pass_but_current_tcp_unreachable" if not tcp_ok else
                          "tcp_reachable_but_xray_https_failed")
        return {"tag": node.get("tag",""), "type": node.get("type",""),
                "server": host, "port": port, "cloud_xray_previous": "pass",
                "tcp_reachable": tcp_ok, "tcp_detail": tcp_detail,
                "xray_https_pass": bool(xray_ok), "xray_https_detail": xray_detail,
                "classification": classification}
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(run, n): i for i,n in enumerate(nodes)}
        done = 0
        for future in concurrent.futures.as_completed(futures):
            i = futures[future]; rows[i] = future.result(); done += 1
            r = rows[i]
            print("[{}/{}] {}: TCP={}; Xray HTTPS={}".format(
                done, len(nodes), r["tag"], "PASS" if r["tcp_reachable"] else "FAIL",
                "PASS" if r["xray_https_pass"] else "FAIL"), flush=True)
    counts = {}
    for r in rows: counts[r["classification"]] = counts.get(r["classification"],0)+1
    report = {"tested_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "candidate_source": "tested-nodes.json entries with previous _xray_test.result=pass and Xray-exportable",
              "candidate_count": len(nodes), "tcp_pass": sum(r["tcp_reachable"] for r in rows),
              "xray_https_pass": sum(r["xray_https_pass"] for r in rows),
              "classification_counts": counts,
              "test_urls": ["https://www.gstatic.com/generate_204","https://cp.cloudflare.com/generate_204"],
              "regional_note": "GitHub-hosted runner results represent GitHub Actions network only; compare with Windows local report separately.",
              "results": rows}
    (ROOT/"retest-report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    with (ROOT/"retest-report.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    print(json.dumps({k:v for k,v in report.items() if k!="results"},ensure_ascii=False,indent=2))

if __name__ == "__main__": main()
