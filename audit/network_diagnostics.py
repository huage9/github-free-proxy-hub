#!/usr/bin/env python3
"""Independent network audit: exact node config fingerprints, TCP, Xray HTTPS, ASN and sample routes."""
import concurrent.futures, csv, hashlib, json, os, shutil, socket, subprocess, time, urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0,str(ROOT/"scripts"))
from test_xray import test_one, xray_uri

SOURCE=ROOT/"docs"/"tested-nodes.json"
FIELDS=("type","server","server_port","tag","method","password","uuid","alter_id","security","encryption","flow","tls","transport")
TCP_TIMEOUT=8

def fingerprint(n):
    payload={k:n.get(k) for k in FIELDS if k in n}
    raw=json.dumps(payload,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
    return hashlib.sha256(raw).hexdigest()

def tcp_test(host,port):
    try:
        with socket.create_connection((str(host),int(port)),timeout=TCP_TIMEOUT):
            return True,"connected"
    except Exception as e:
        return False,(type(e).__name__+": "+str(e))[:300]

def get_json(url,timeout=12):
    req=urllib.request.Request(url,headers={"User-Agent":"github-free-proxy-hub-network-audit/1.0"})
    with urllib.request.urlopen(req,timeout=timeout) as r: return json.loads(r.read().decode())

def egress():
    try: return get_json("https://ipwho.is/") 
    except Exception as e: return {"error":str(e)[:200]}

def netinfo(ip):
    try:
        d=get_json("https://stat.ripe.net/data/network-info/data.json?resource="+ip)
        x=d.get("data",{})
        return {"prefix":x.get("prefix"),"asns":x.get("asns",[]),"holder":x.get("holder")}
    except Exception as e: return {"error":str(e)[:180]}

def route(ip):
    cmd=shutil.which("traceroute") or shutil.which("tracepath")
    if not cmd: return "traceroute utility unavailable"
    args=[cmd,"-n","-m","12","-w","1",ip] if cmd.endswith("traceroute") else [cmd,"-n",ip]
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=25)
        return (p.stdout+"\n"+p.stderr)[-5000:]
    except Exception as e: return "route error: "+str(e)[:200]

def main():
    data=json.loads(SOURCE.read_text(encoding="utf-8"))
    nodes=[n for n in data.get("outbounds",[]) if n.get("_xray_test",{}).get("result")=="pass" and xray_uri(n)]
    if not nodes: raise SystemExit("No eligible cloud Xray-passed nodes")
    xray=shutil.which("xray")
    if not xray: raise SystemExit("xray not found")
    try: version=subprocess.run([xray,"version"],capture_output=True,text=True,timeout=5).stdout.splitlines()[0]
    except Exception: version="unknown"
    commit=os.environ.get("GITHUB_SHA","unknown")
    print("Xray:",version,"Commit:",commit,"Candidates:",len(nodes),flush=True)
    ipmeta=egress()
    print("Runner egress metadata:",json.dumps(ipmeta,ensure_ascii=False),flush=True)
    # Resolve network metadata once per unique IP; no credentials are sent.
    ips=sorted({str(n["server"]) for n in nodes})
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        metas=dict(zip(ips,pool.map(netinfo,ips)))
    rows=[None]*len(nodes)
    def run(pair):
        i,n=pair; host=str(n["server"]); port=int(n["server_port"])
        tcp_ok,tcp_detail=tcp_test(host,port)
        try: xok,xdetail=test_one(n,xray)
        except Exception as e: xok,xdetail=False,(type(e).__name__+": "+str(e))[:300]
        m=metas.get(host,{})
        return {"tag":n.get("tag",""),"type":n.get("type",""),"server":host,"port":port,
          "config_sha256":fingerprint(n),"tcp_reachable":tcp_ok,"tcp_detail":tcp_detail,
          "xray_https_pass":bool(xok),"xray_https_detail":xdetail,
          "bgp_prefix":m.get("prefix"),"origin_asns":json.dumps(m.get("asns",[])),
          "network_holder":m.get("holder"),"network_lookup_error":m.get("error",""),
          "xray_version":version,"source_commit":commit}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for i,r in enumerate(pool.map(run,enumerate(nodes))):
            rows[i]=r
            print("[{}/{}] {} TCP={} Xray={}".format(i+1,len(nodes),r["tag"],r["tcp_reachable"],r["xray_https_pass"]),flush=True)
    # Trace a small, deterministic sample (first three unique IPs).
    sample=[]
    for ip in ips[:3]:
        sample.append({"ip":ip,"route":route(ip)})
    report={"created_utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
      "runner_egress":ipmeta,"xray_version":version,"source_commit":commit,
      "candidate_count":len(rows),"tcp_pass":sum(r["tcp_reachable"] for r in rows),
      "xray_https_pass":sum(r["xray_https_pass"] for r in rows),
      "test_urls":["https://www.gstatic.com/generate_204","https://cp.cloudflare.com/generate_204"],
      "config_fingerprint":"SHA256 of canonical JSON containing protocol, endpoint, tag and authentication/transport fields; raw credentials are not written to report",
      "route_samples":sample,"results":rows}
    (ROOT/"network-audit-report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    with (ROOT/"network-audit-report.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    print(json.dumps({k:v for k,v in report.items() if k not in ("results","route_samples")},ensure_ascii=False,indent=2))
if __name__=="__main__": main()
