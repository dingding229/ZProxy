#!/usr/bin/env python3
import json
import os
import re
import sqlite3
import statistics
import subprocess
import time

REMOTE_DIR = os.environ["REMOTE_DIR"]
WORK = os.environ["WORK"]
PBIN = os.environ["PBIN"]
PNET = os.environ["PNET"]
PMST = os.environ["PMST"]
PAGT = os.environ["PAGT"]
PSNK = os.environ["PSNK"]
PSB = os.environ["PSB"]
PLDG = os.environ["PLDG"]
GO_IMAGE = os.environ["GO_IMAGE"]
SINGBOX_IMAGE = os.environ["SINGBOX_IMAGE"]
ADMIN_PASS = os.environ["ADMIN_PASS"]
RUNS = int(os.environ["RUNS"])


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\nstdout: {r.stdout}\nstderr: {r.stderr}")
    return r.stdout.strip()


def read_proc_stats(ctr):
    out = sh(
        f"docker exec {ctr} sh -c '"
        f"grep -E \"^(VmRSS|Threads):\" /proc/1/status; "
        f"cat /proc/1/stat; "
        f"echo CTXT_SW; awk \"/^(voluntary_ctxt_switches|nonvoluntary_ctxt_switches):/{{s+=\\$2}} END{{print s+0}}\" /proc/1/task/*/status; "
        f"echo CGROUP_MEM; cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0'"
    )
    rss_kb = 0
    threads = 0
    cpu_ticks = 0
    ctxt_sw = 0
    cgroup_bytes = 0
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("VmRSS:"):
            rss_kb = int(line.split()[1])
        elif line.startswith("Threads:"):
            threads = int(line.split()[1])
        elif line.startswith("1 ("):
            after = line.split(") ", 1)[1].split()
            cpu_ticks = int(after[11]) + int(after[12])
        elif line == "CTXT_SW" and i + 1 < len(lines):
            try:
                ctxt_sw = int(lines[i + 1].strip())
            except Exception:
                ctxt_sw = 0
        elif line == "CGROUP_MEM" and i + 1 < len(lines):
            try:
                cgroup_bytes = int(lines[i + 1].strip())
            except Exception:
                cgroup_bytes = 0
    return {
        "rss_mb": round(rss_kb / 1024.0, 2),
        "cgroup_mb": round(cgroup_bytes / (1024 * 1024), 2),
        "threads": threads,
        "cpu_ticks": cpu_ticks,
        "ctxt_sw": ctxt_sw,
    }


def sample_cpu_mem_wakeups(ctr, dur_sec=10):
    s0 = read_proc_stats(ctr)
    t0 = time.monotonic()
    time.sleep(dur_sec)
    s1 = read_proc_stats(ctr)
    dt = max(time.monotonic() - t0, 0.1)
    cpu_pct = round(((s1["cpu_ticks"] - s0["cpu_ticks"]) / 100.0) / dt * 100.0, 3)
    wakeups_per_sec = round((s1["ctxt_sw"] - s0["ctxt_sw"]) / dt, 2)
    return {
        "cpu_pct": cpu_pct,
        "wakeups_per_sec": wakeups_per_sec,
        "rss_mb": s1["rss_mb"],
        "cgroup_mb": s1["cgroup_mb"],
        "threads": s1["threads"],
    }


def pprof_goroutines(ctr, port):
    out = sh(
        f"docker run --rm --network container:{ctr} {GO_IMAGE} curl -fsS http://127.0.0.1:{port}/debug/pprof/goroutine?debug=1 | head -n 1",
        check=False,
    )
    parts = out.split()
    try:
        return int(parts[-1])
    except Exception:
        return -1


def pprof_heap_summary(ctr, port):
    out = sh(
        f"docker run --rm --network container:{ctr} {GO_IMAGE} curl -fsS http://127.0.0.1:{port}/debug/pprof/heap?debug=1 | tail -n 35",
        check=False,
    )
    info = {}
    for line in out.splitlines():
        if line.startswith("# HeapInuse ="):
            info["heap_inuse_mb"] = round(int(line.split("=")[1].strip()) / (1024 * 1024), 2)
        elif line.startswith("# HeapAlloc ="):
            info["heap_alloc_mb"] = round(int(line.split("=")[1].strip()) / (1024 * 1024), 2)
    return info


def med(vals):
    return round(statistics.median(vals), 3) if vals else 0


def setup_net():
    sh(f"docker rm -f {PLDG} {PSB} {PSNK} {PAGT} {PMST} >/dev/null 2>&1 || true", check=False)
    sh(f"docker network rm {PNET} >/dev/null 2>&1 || true", check=False)
    sh(f"docker network create {PNET}")


def start_master():
    mdir = f"{WORK}/master-data"
    sh(f"rm -rf {mdir} && mkdir -p {mdir}")
    with open(f"{mdir}/config.yaml", "w") as f:
        f.write(
            'listen: "0.0.0.0:8080"\n'
            'data_dir: "/var/lib/zproxy"\n'
            "log:\n"
            '  level: "warn"\n'
            '  output: "stderr"\n'
        )
    sh(
        f"docker run -d --name {PMST} --network {PNET} "
        f"-v {REMOTE_DIR}/{PBIN}/zproxy-master:/usr/local/bin/zproxy-master:ro "
        f"-v {REMOTE_DIR}/{mdir}/config.yaml:/etc/zproxy/config.yaml:ro "
        f"-v {REMOTE_DIR}/{mdir}:/var/lib/zproxy "
        f"debian:bookworm-slim /usr/local/bin/zproxy-master -c /etc/zproxy/config.yaml"
    )
    for _ in range(30):
        out = sh(f"docker run --rm --network {PNET} {GO_IMAGE} curl -fsS http://{PMST}:8080/healthz", check=False)
        if "ok" in out:
            setup_admin_from_logs()
            return
        time.sleep(0.5)
    raise RuntimeError("master did not become healthy")


def setup_admin_from_logs(cookie_file=None):
    key = ""
    for _ in range(30):
        logs = sh(f"docker logs {PMST} 2>&1", check=False)
        matches = re.findall(r'"setup_key":"([A-Z2-7-]+)"|setup_key=([A-Z2-7-]+)', logs)
        for m in matches:
            cand = m[0] or m[1]
            if cand:
                key = cand
        if key:
            break
        status = sh(f"docker run --rm --network {PNET} {GO_IMAGE} curl -sS http://{PMST}:8080/api/auth/setup", check=False)
        if '"needs_setup":false' in status:
            return
        time.sleep(0.5)
    if not key:
        tail = sh(f"docker logs --tail 40 {PMST} 2>&1", check=False)
        raise RuntimeError(f"failed to extract setup_key from {PMST} logs:\n{tail}")
    api_call(
        "POST",
        "/api/auth/setup",
        {"setup_key": key, "username": "admin", "password": ADMIN_PASS},
        cookie_file,
    )


def api_call(method, path, body=None, cookie_file=None):
    cflag = f"-b {cookie_file} -c {cookie_file}" if cookie_file else ""
    dflag = ""
    if body is not None:
        raw = json.dumps(body).replace("'", "'\\''")
        dflag = f"-H 'Content-Type: application/json' -d '{raw}'"
    return sh(
        f"docker run --rm --network {PNET} -v {REMOTE_DIR}/{WORK}:/work {GO_IMAGE} "
        f"curl -fsS -X {method} {cflag} {dflag} http://{PMST}:8080{path}"
    )


results = {"runs": RUNS, "agent": {}}

print("[perf2] === Starting Agent Benchmarks ===", flush=True)
setup_net()
start_master()
sh(f"rm -f {WORK}/cookies.txt")
api_call("POST", "/api/auth/login", {"username": "admin", "password": ADMIN_PASS}, "/work/cookies.txt")

db = sqlite3.connect(f"{WORK}/master-data/zproxy.db")
db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')")
db.commit()
db.close()

nr = json.loads(api_call("POST", "/api/nodes", {"name": "perf2-agent", "address": "127.0.0.1"}, "/work/cookies.txt"))
node_id = nr.get("node", {}).get("id", nr.get("id"))
node_token = nr["token"]

ur = json.loads(api_call("POST", "/api/users", {"name": "perf2-user"}, "/work/cookies.txt"))
uid = ur["id"]
socks_user = ur["socks_user"]
socks_pass = ur["socks_pass"]
ss_key = ur["ss_key"]
anytls_pass = ur["anytls_pass"]
user_uuid = ur["uuid"]

adir = f"{WORK}/agent-data"
sh(f"rm -rf {adir} && mkdir -p {adir}")
with open(f"{adir}/config.yaml", "w") as f:
    f.write(
        f'master_url: "http://{PMST}:8080"\n'
        f'token: "{node_token}"\n'
        'data_dir: "/var/lib/zproxy-agent"\n'
        "log:\n"
        '  level: "warn"\n'
        '  output: "stderr"\n'
    )
sh(
    f"docker run -d --name {PAGT} --network {PNET} "
    f"-e ZPROXY_PPROF_ADDR=127.0.0.1:6061 "
    f"-v {REMOTE_DIR}/{PBIN}/zproxy-agent:/usr/local/bin/zproxy-agent:ro "
    f"-v {REMOTE_DIR}/{adir}/config.yaml:/etc/zproxy-agent/config.yaml:ro "
    f"-v {REMOTE_DIR}/{adir}:/var/lib/zproxy-agent "
    f"debian:bookworm-slim /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml"
)

for _ in range(30):
    nj = json.loads(api_call("GET", f"/api/nodes/{node_id}", None, "/work/cookies.txt"))
    if nj.get("online"):
        break
    time.sleep(0.5)
time.sleep(3)

# 1. Agent Idle (no inbounds, pure idle)
print("[perf2] [1/4] Measuring Agent Idle (goroutines & wakeups/sec)...", flush=True)
idle_samples = []
for r in range(RUNS):
    s = sample_cpu_mem_wakeups(PAGT, 10)
    s["goroutines"] = pprof_goroutines(PAGT, 6061)
    s.update(pprof_heap_summary(PAGT, 6061))
    idle_samples.append(s)
results["agent"]["idle"] = {
    "cpu_pct": med([x["cpu_pct"] for x in idle_samples]),
    "wakeups_per_sec": med([x["wakeups_per_sec"] for x in idle_samples]),
    "rss_mb": med([x["rss_mb"] for x in idle_samples]),
    "heap_inuse_mb": med([x.get("heap_inuse_mb", 0) for x in idle_samples]),
    "goroutines": med([x["goroutines"] for x in idle_samples]),
}

# Configure 3 inbounds: socks5 (*net.TCPConn), ss2022 (wrapped conn), anytls (multiplexed stream)
api_call(
    "POST",
    f"/api/nodes/{node_id}/inbounds",
    {
        "tag": "perf2-socks5",
        "protocol": "socks5",
        "listen": "::",
        "port": 21001,
        "settings": {"udp": True},
        "enabled": True,
    },
    "/work/cookies.txt",
)
ib_ss = json.loads(
    api_call(
        "POST",
        f"/api/nodes/{node_id}/inbounds",
        {
            "tag": "perf2-ss2022",
            "protocol": "ss2022",
            "listen": "::",
            "port": 21002,
            "settings": {"method": "2022-blake3-aes-256-gcm", "udp": True},
            "enabled": True,
        },
        "/work/cookies.txt",
    )
)
ss_srv_key = ib_ss["settings"]["server_key"]

ss_cert = json.loads(api_call("POST", "/api/inbounds/anytls-selfsigned", {"server_name": "anytls.local"}, "/work/cookies.txt"))
api_call(
    "POST",
    f"/api/nodes/{node_id}/inbounds",
    {
        "tag": "perf2-anytls",
        "protocol": "anytls",
        "listen": "::",
        "port": 21005,
        "settings": {"cert_pem": ss_cert["cert_pem"], "key_pem": ss_cert["key_pem"]},
        "enabled": True,
    },
    "/work/cookies.txt",
)

kp = json.loads(api_call("POST", "/api/inbounds/reality-keypair", {}, "/work/cookies.txt"))
reality_priv = kp["private_key"]
reality_pub = kp["public_key"]
reality_sni = "www.microsoft.com"
reality_sid = "a1b2c3d4"
api_call(
    "POST",
    f"/api/nodes/{node_id}/inbounds",
    {
        "tag": "perf2-vless-reality",
        "protocol": "vless",
        "listen": "::",
        "port": 21006,
        "settings": {
            "flow": "",
            "decryption": "none",
            "udp": True,
            "transport": {"type": "tcp"},
            "security": {
                "type": "reality",
                "reality": {
                    "dest": f"{reality_sni}:443",
                    "server_names": [reality_sni],
                    "private_key": reality_priv,
                    "short_ids": [reality_sid],
                },
            },
        },
        "enabled": True,
    },
    "/work/cookies.txt",
)

sn_list = json.loads(api_call("GET", "/api/sub-nodes", None, "/work/cookies.txt")).get("sub_nodes") or []
plan = json.loads(api_call("POST", "/api/plans", {"name": "perf2-plan", "sub_node_ids": [s["id"] for s in sn_list]}, "/work/cookies.txt"))
api_call("POST", f"/api/users/{uid}/plans", {"plan_id": plan["id"]}, "/work/cookies.txt")

for _ in range(40):
    nj = json.loads(api_call("GET", f"/api/nodes/{node_id}", None, "/work/cookies.txt"))
    if nj.get("revision", 0) > 0 and nj.get("applied_rev") == nj.get("revision"):
        break
    time.sleep(0.5)

sh(
    f"docker run -d --name {PSNK} --network {PNET} "
    f"-v {REMOTE_DIR}/{PBIN}/perf2-loadgen:/usr/local/bin/perf2-loadgen:ro "
    f"debian:bookworm-slim /usr/local/bin/perf2-loadgen sink"
)
time.sleep(1)

# 2. Agent 1000 Silent TCP
print("[perf2] [2/4] Measuring Agent 1000 Silent TCP...", flush=True)
tcp_samples = []
for r in range(RUNS):
    p = subprocess.Popen(
        f"docker run --rm --name {PLDG} --network {PNET} "
        f"-v {REMOTE_DIR}/{PBIN}/perf2-loadgen:/usr/local/bin/perf2-loadgen:ro "
        f"debian:bookworm-slim /usr/local/bin/perf2-loadgen agent-idle-tcp "
        f"-proxy {PAGT}:21001 -user {socks_user} -pass {socks_pass} -target {PSNK}:9001 -n 1000 -hold 15s",
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ready_line = p.stdout.readline().strip()
    print(f"  run {r+1}: {ready_line}", flush=True)
    time.sleep(2)
    s = sample_cpu_mem_wakeups(PAGT, 8)
    s["goroutines"] = pprof_goroutines(PAGT, 6061)
    s.update(pprof_heap_summary(PAGT, 6061))
    p.wait()
    tcp_samples.append(s)
    time.sleep(2)
results["agent"]["idle_tcp_1000"] = {
    "cpu_pct": med([x["cpu_pct"] for x in tcp_samples]),
    "rss_mb": med([x["rss_mb"] for x in tcp_samples]),
    "heap_inuse_mb": med([x.get("heap_inuse_mb", 0) for x in tcp_samples]),
    "goroutines": med([x["goroutines"] for x in tcp_samples]),
}

# 3. Agent 200 UDP sessions
print("[perf2] [3/4] Measuring Agent 200 UDP sessions...", flush=True)
udp_samples = []
for r in range(RUNS):
    p = subprocess.Popen(
        f"docker run --rm --name {PLDG} --network {PNET} "
        f"-v {REMOTE_DIR}/{PBIN}/perf2-loadgen:/usr/local/bin/perf2-loadgen:ro "
        f"debian:bookworm-slim /usr/local/bin/perf2-loadgen agent-udp "
        f"-proxy {PAGT}:21001 -user {socks_user} -pass {socks_pass} -target {PSNK}:9003 -n 200 -hold 15s",
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ready_line = p.stdout.readline().strip()
    print(f"  run {r+1}: {ready_line}", flush=True)
    time.sleep(2)
    s = sample_cpu_mem_wakeups(PAGT, 8)
    s["goroutines"] = pprof_goroutines(PAGT, 6061)
    s.update(pprof_heap_summary(PAGT, 6061))
    p.wait()
    udp_samples.append(s)
    time.sleep(2)
results["agent"]["udp_200"] = {
    "cpu_pct": med([x["cpu_pct"] for x in udp_samples]),
    "rss_mb": med([x["rss_mb"] for x in udp_samples]),
    "heap_inuse_mb": med([x.get("heap_inuse_mb", 0) for x in udp_samples]),
    "goroutines": med([x["goroutines"] for x in udp_samples]),
}

# 4. Throughput (1 stream & 32 streams across socks5, ss2022, anytls, vless-reality)
sb_cfg = {
    "log": {"level": "error"},
    "inbounds": [
        {"type": "socks", "tag": "in-ss2022", "listen": "0.0.0.0", "listen_port": 10802},
        {"type": "socks", "tag": "in-anytls", "listen": "0.0.0.0", "listen_port": 10805},
        {"type": "socks", "tag": "in-vless", "listen": "0.0.0.0", "listen_port": 10806},
    ],
    "outbounds": [
        {
            "type": "shadowsocks",
            "tag": "out-ss2022",
            "server": PAGT,
            "server_port": 21002,
            "method": "2022-blake3-aes-256-gcm",
            "password": f"{ss_srv_key}:{ss_key}",
        },
        {
            "type": "anytls",
            "tag": "out-anytls",
            "server": PAGT,
            "server_port": 21005,
            "password": anytls_pass,
            "tls": {"enabled": True, "insecure": True},
        },
        {
            "type": "vless",
            "tag": "out-vless",
            "server": PAGT,
            "server_port": 21006,
            "uuid": user_uuid,
            "tls": {
                "enabled": True,
                "server_name": reality_sni,
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": reality_pub, "short_id": reality_sid},
            },
        },
    ],
    "route": {
        "rules": [
            {"inbound": ["in-ss2022"], "outbound": "out-ss2022"},
            {"inbound": ["in-anytls"], "outbound": "out-anytls"},
            {"inbound": ["in-vless"], "outbound": "out-vless"},
        ]
    },
}
with open(f"{WORK}/singbox.json", "w") as f:
    json.dump(sb_cfg, f)
sh(
    f"docker run -d --name {PSB} --network {PNET} "
    f"-v {REMOTE_DIR}/{WORK}/singbox.json:/etc/sing-box/config.json:ro "
    f"{SINGBOX_IMAGE} run -c /etc/sing-box/config.json"
)
time.sleep(2)

print("[perf2] [4/4] Measuring Throughput (socks5, ss2022, anytls, vless-reality; 1 & 32 streams)...", flush=True)
protos = [
    ("socks5", f"{PAGT}:21001", socks_user, socks_pass),
    ("ss2022", f"{PSB}:10802", "", ""),
    ("anytls", f"{PSB}:10805", "", ""),
    ("vless-reality", f"{PSB}:10806", "", ""),
]
results["agent"]["throughput"] = {}
for pname, paddr, pu, pp in protos:
    results["agent"]["throughput"][pname] = {}
    for streams in [1, 32]:
        mbps_list, cpu_list = [], []
        for r in range(RUNS):
            auth = f"-user {pu} -pass {pp}" if pu else ""
            s0 = read_proc_stats(PAGT)
            t0 = time.monotonic()
            out = sh(
                f"docker run --rm --name {PLDG} --network {PNET} "
                f"-v {REMOTE_DIR}/{PBIN}/perf2-loadgen:/usr/local/bin/perf2-loadgen:ro "
                f"debian:bookworm-slim /usr/local/bin/perf2-loadgen throughput "
                f"-proxy {paddr} {auth} -target {PSNK}:9002 -streams {streams} -dur 5s",
                check=False,
            )
            dt = max(time.monotonic() - t0, 0.1)
            s1 = read_proc_stats(PAGT)
            cpu_pct = round(((s1["cpu_ticks"] - s0["cpu_ticks"]) / 100.0) / dt * 100.0, 2)
            try:
                d = json.loads(out.splitlines()[-1])
                mbps_list.append(d["MBps"])
                cpu_list.append(cpu_pct)
            except Exception as e:
                print(f"  WARN {pname} s{streams} run {r} failed: {out} ({e})", flush=True)
        results["agent"]["throughput"][pname][f"s{streams}"] = {
            "MBps": med(mbps_list),
            "agent_cpu_pct": med(cpu_list),
        }

with open(f"{WORK}/results.json", "w") as f:
    json.dump(results, f, indent=2)
