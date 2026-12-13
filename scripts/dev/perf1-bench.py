#!/usr/bin/env python3
import json
import os
import re
import statistics
import subprocess
import sys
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
COOLDOWN_SEC = int(os.environ["COOLDOWN_SEC"])
SKIP_AGENT = os.environ.get("SKIP_AGENT", "0") == "1"
SKIP_MASTER = os.environ.get("SKIP_MASTER", "0") == "1"


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\nstdout: {r.stdout}\nstderr: {r.stderr}")
    return r.stdout.strip()


def read_proc_stats(ctr):
    out = sh(
        f"docker exec {ctr} sh -c 'grep -E \"^(VmRSS|VmSize|Threads):\" /proc/1/status; "
        f"cat /proc/1/stat; echo CGROUP_MEM; cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0'"
    )
    rss_kb = 0
    threads = 0
    cpu_ticks = 0
    cgroup_bytes = 0
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("VmRSS:"):
            rss_kb = int(line.split()[1])
        elif line.startswith("Threads:"):
            threads = int(line.split()[1])
        elif line.startswith("1 ("):
            after = line.split(") ", 1)[1].split()
            # utime is field 14 (index 11 after state), stime is 15 (index 12)
            cpu_ticks = int(after[11]) + int(after[12])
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
    }


def sample_cpu_and_mem(ctr, dur_sec=10):
    s0 = read_proc_stats(ctr)
    t0 = time.monotonic()
    time.sleep(dur_sec)
    s1 = read_proc_stats(ctr)
    dt = time.monotonic() - t0
    cpu_pct = round(((s1["cpu_ticks"] - s0["cpu_ticks"]) / 100.0) / dt * 100.0, 3)
    return {
        "cpu_pct": cpu_pct,
        "rss_mb": s1["rss_mb"],
        "cgroup_mb": s1["cgroup_mb"],
        "threads": s1["threads"],
    }


def fetch_pprof(ctr, port, profile, out_file, query=""):
    url = f"http://127.0.0.1:{port}/debug/pprof/{profile}"
    if query:
        url += "?" + query
    sh(f'docker run --rm --network container:{ctr} {GO_IMAGE} curl -fsS "{url}" -o /dev/stdout > {out_file}')


def pprof_top(profile_file, sample_index="", n=10):
    idx = f"-sample_index={sample_index}" if sample_index else ""
    return sh(
        f"docker run --rm -v {REMOTE_DIR}:/src -w /src {GO_IMAGE} go tool pprof -top -nodecount={n} {idx} /src/{profile_file}",
        check=False,
    )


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
        elif line.startswith("# HeapSys ="):
            info["heap_sys_mb"] = round(int(line.split("=")[1].strip()) / (1024 * 1024), 2)
        elif line.startswith("# HeapReleased ="):
            info["heap_released_mb"] = round(int(line.split("=")[1].strip()) / (1024 * 1024), 2)
        elif line.startswith("# NumGC ="):
            info["num_gc"] = int(line.split("=")[1].strip())
    return info


def med(vals):
    return round(statistics.median(vals), 3) if vals else 0


def setup_net():
    sh(f"docker rm -f {PLDG} {PSB} {PSNK} {PAGT} {PMST} >/dev/null 2>&1 || true", check=False)
    sh(f"docker network rm {PNET} >/dev/null 2>&1 || true", check=False)
    sh(f"docker network create {PNET}")


def start_master(data_sub, pprof_port=6060):
    mdir = f"{WORK}/{data_sub}"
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
        f"-e ZPROXY_PPROF_ADDR=127.0.0.1:{pprof_port} "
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
    cmd = (
        f"docker run --rm --network {PNET} -v {REMOTE_DIR}/{WORK}:/work {GO_IMAGE} "
        f"curl -fsS -X {method} {cflag} {dflag} http://{PMST}:8080{path}"
    )
    return sh(cmd)


results = {"runs": RUNS, "cooldown_sec": COOLDOWN_SEC, "agent": {}, "master": {}, "pprof_top10": {}}

# ======================== AGENT BENCHMARKS ========================
if not SKIP_AGENT:
    print("[perf1] === Starting Agent Benchmarks ===", flush=True)
    setup_net()
    start_master("agent-master", 6060)
    sh(f"rm -f {WORK}/cookies.txt")
    api_call("POST", "/api/auth/login", {"username": "admin", "password": ADMIN_PASS}, "/work/cookies.txt")

    # Allow private IPs so agent can proxy to our local sink container
    import sqlite3

    db = sqlite3.connect(f"{WORK}/agent-master/zproxy.db")
    db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')")
    db.commit()
    db.close()

    nr = json.loads(api_call("POST", "/api/nodes", {"name": "perf-agent", "address": "127.0.0.1"}, "/work/cookies.txt"))
    node_id = nr.get("node", {}).get("id", nr.get("id"))
    node_token = nr["token"]

    ur = json.loads(api_call("POST", "/api/users", {"name": "perf-user"}, "/work/cookies.txt"))
    uid = ur["id"]
    socks_user = ur["socks_user"]
    socks_pass = ur["socks_pass"]
    uuid = ur["uuid"]
    ss_key = ur["ss_key"]
    anytls_pass = ur["anytls_pass"]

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

    # 1. Agent Idle
    print("[perf1] Measuring Agent Idle...", flush=True)
    idle_samples = []
    for r in range(RUNS):
        s = sample_cpu_and_mem(PAGT, 10)
        s["goroutines"] = pprof_goroutines(PAGT, 6061)
        s.update(pprof_heap_summary(PAGT, 6061))
        idle_samples.append(s)
    fetch_pprof(PAGT, 6061, "profile", f"{WORK}/agent-idle-cpu.pb.gz", "seconds=10")
    fetch_pprof(PAGT, 6061, "heap", f"{WORK}/agent-idle-heap.pb.gz")
    results["agent"]["idle"] = {
        "cpu_pct": med([x["cpu_pct"] for x in idle_samples]),
        "rss_mb": med([x["rss_mb"] for x in idle_samples]),
        "cgroup_mb": med([x["cgroup_mb"] for x in idle_samples]),
        "heap_inuse_mb": med([x.get("heap_inuse_mb", 0) for x in idle_samples]),
        "goroutines": med([x["goroutines"] for x in idle_samples]),
    }
    results["pprof_top10"]["agent_idle_cpu"] = pprof_top(f"{WORK}/agent-idle-cpu.pb.gz")
    results["pprof_top10"]["agent_idle_heap"] = pprof_top(f"{WORK}/agent-idle-heap.pb.gz", "inuse_space")

    # Configure 5 protocol inbounds
    print("[perf1] Configuring 5 protocol inbounds...", flush=True)
    api_call(
        "POST",
        f"/api/nodes/{node_id}/inbounds",
        {
            "tag": "perf-socks5",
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
                "tag": "perf-ss2022",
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

    rkp = json.loads(api_call("POST", "/api/inbounds/reality-keypair", {}, "/work/cookies.txt"))
    api_call(
        "POST",
        f"/api/nodes/{node_id}/inbounds",
        {
            "tag": "perf-vless",
            "protocol": "vless",
            "listen": "::",
            "port": 21003,
            "settings": {
                "flow": "xtls-rprx-vision",
                "decryption": "none",
                "udp": True,
                "transport": {"type": "tcp"},
                "security": {
                    "type": "reality",
                    "reality": {
                        "dest": "www.microsoft.com:443",
                        "server_names": ["www.microsoft.com"],
                        "private_key": rkp["private_key"],
                        "short_ids": ["a1b2c3d4"],
                    },
                },
            },
            "enabled": True,
        },
        "/work/cookies.txt",
    )

    ss_cert = json.loads(api_call("POST", "/api/inbounds/anytls-selfsigned", {"server_name": "hy2.local"}, "/work/cookies.txt"))
    api_call(
        "POST",
        f"/api/nodes/{node_id}/inbounds",
        {
            "tag": "perf-hy2",
            "protocol": "hysteria2",
            "listen": "::",
            "port": 21004,
            "settings": {
                "cert_pem": ss_cert["cert_pem"],
                "key_pem": ss_cert["key_pem"],
                "ignore_client_bandwidth": True,
                "udp": True,
            },
            "enabled": True,
        },
        "/work/cookies.txt",
    )

    api_call(
        "POST",
        f"/api/nodes/{node_id}/inbounds",
        {
            "tag": "perf-anytls",
            "protocol": "anytls",
            "listen": "::",
            "port": 21005,
            "settings": {"cert_pem": ss_cert["cert_pem"], "key_pem": ss_cert["key_pem"]},
            "enabled": True,
        },
        "/work/cookies.txt",
    )

    sn_list = json.loads(api_call("GET", "/api/sub-nodes", None, "/work/cookies.txt")).get("sub_nodes") or []
    plan = json.loads(api_call("POST", "/api/plans", {"name": "perf1-plan", "sub_node_ids": [s["id"] for s in sn_list]}, "/work/cookies.txt"))
    api_call("POST", f"/api/users/{uid}/plans", {"plan_id": plan["id"]}, "/work/cookies.txt")

    for _ in range(40):
        nj = json.loads(api_call("GET", f"/api/nodes/{node_id}", None, "/work/cookies.txt"))
        if nj.get("revision", 0) > 0 and nj.get("applied_rev") == nj.get("revision"):
            break
        time.sleep(0.5)

    # Start sink server
    sh(
        f"docker run -d --name {PSNK} --network {PNET} "
        f"-v {REMOTE_DIR}/{PBIN}/perf1-loadgen:/usr/local/bin/perf1-loadgen:ro "
        f"debian:bookworm-slim /usr/local/bin/perf1-loadgen sink"
    )
    time.sleep(1)

    # 2. Agent 1000 Idle TCP
    print("[perf1] Measuring Agent 1000 Idle TCP...", flush=True)
    tcp_samples = []
    for r in range(RUNS):
        p = subprocess.Popen(
            f"docker run --rm --name {PLDG} --network {PNET} "
            f"-v {REMOTE_DIR}/{PBIN}/perf1-loadgen:/usr/local/bin/perf1-loadgen:ro "
            f"debian:bookworm-slim /usr/local/bin/perf1-loadgen agent-idle-tcp "
            f"-proxy {PAGT}:21001 -user {socks_user} -pass {socks_pass} -target {PSNK}:9001 -n 1000 -hold 15s",
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_line = p.stdout.readline().strip()
        print(f"  run {r+1}: {ready_line}", flush=True)
        time.sleep(2)
        s = sample_cpu_and_mem(PAGT, 8)
        s["goroutines"] = pprof_goroutines(PAGT, 6061)
        s.update(pprof_heap_summary(PAGT, 6061))
        if r == 0:
            fetch_pprof(PAGT, 6061, "heap", f"{WORK}/agent-1000tcp-heap.pb.gz")
            fetch_pprof(PAGT, 6061, "goroutine", f"{WORK}/agent-1000tcp-goroutine.pb.gz")
        p.wait()
        tcp_samples.append(s)
        time.sleep(2)
    results["agent"]["idle_tcp_1000"] = {
        "cpu_pct": med([x["cpu_pct"] for x in tcp_samples]),
        "rss_mb": med([x["rss_mb"] for x in tcp_samples]),
        "cgroup_mb": med([x["cgroup_mb"] for x in tcp_samples]),
        "heap_inuse_mb": med([x.get("heap_inuse_mb", 0) for x in tcp_samples]),
        "goroutines": med([x["goroutines"] for x in tcp_samples]),
    }
    results["pprof_top10"]["agent_1000tcp_heap"] = pprof_top(f"{WORK}/agent-1000tcp-heap.pb.gz", "inuse_space")

    # 3. Agent 200 UDP sessions
    print("[perf1] Measuring Agent 200 UDP sessions...", flush=True)
    udp_samples = []
    for r in range(RUNS):
        p = subprocess.Popen(
            f"docker run --rm --name {PLDG} --network {PNET} "
            f"-v {REMOTE_DIR}/{PBIN}/perf1-loadgen:/usr/local/bin/perf1-loadgen:ro "
            f"debian:bookworm-slim /usr/local/bin/perf1-loadgen agent-udp "
            f"-proxy {PAGT}:21001 -user {socks_user} -pass {socks_pass} -target {PSNK}:9003 -n 200 -hold 15s",
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready_line = p.stdout.readline().strip()
        print(f"  run {r+1}: {ready_line}", flush=True)
        time.sleep(2)
        s = sample_cpu_and_mem(PAGT, 8)
        s["goroutines"] = pprof_goroutines(PAGT, 6061)
        s.update(pprof_heap_summary(PAGT, 6061))
        if r == 0:
            fetch_pprof(PAGT, 6061, "heap", f"{WORK}/agent-200udp-heap.pb.gz")
            fetch_pprof(PAGT, 6061, "allocs", f"{WORK}/agent-200udp-allocs.pb.gz")
        p.wait()
        udp_samples.append(s)
        time.sleep(2)
    results["agent"]["udp_200"] = {
        "cpu_pct": med([x["cpu_pct"] for x in udp_samples]),
        "rss_mb": med([x["rss_mb"] for x in udp_samples]),
        "cgroup_mb": med([x["cgroup_mb"] for x in udp_samples]),
        "heap_inuse_mb": med([x.get("heap_inuse_mb", 0) for x in udp_samples]),
        "goroutines": med([x["goroutines"] for x in udp_samples]),
    }
    results["pprof_top10"]["agent_200udp_heap"] = pprof_top(f"{WORK}/agent-200udp-heap.pb.gz", "inuse_space")
    results["pprof_top10"]["agent_200udp_allocs"] = pprof_top(f"{WORK}/agent-200udp-allocs.pb.gz", "alloc_space")

    # 4. Throughput across 5 protocols
    sb_cfg = {
        "log": {"level": "error"},
        "inbounds": [
            {"type": "socks", "tag": "in-ss2022", "listen": "0.0.0.0", "listen_port": 10802},
            {"type": "socks", "tag": "in-vless", "listen": "0.0.0.0", "listen_port": 10803},
            {"type": "socks", "tag": "in-hy2", "listen": "0.0.0.0", "listen_port": 10804},
            {"type": "socks", "tag": "in-anytls", "listen": "0.0.0.0", "listen_port": 10805},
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
                "type": "vless",
                "tag": "out-vless",
                "server": PAGT,
                "server_port": 21003,
                "uuid": uuid,
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": "www.microsoft.com",
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": rkp["public_key"], "short_id": "a1b2c3d4"},
                },
            },
            {
                "type": "hysteria2",
                "tag": "out-hy2",
                "server": PAGT,
                "server_port": 21004,
                "password": uuid,
                "tls": {"enabled": True, "server_name": "hy2.local", "insecure": True},
            },
            {
                "type": "anytls",
                "tag": "out-anytls",
                "server": PAGT,
                "server_port": 21005,
                "password": anytls_pass,
                "tls": {"enabled": True, "insecure": True},
            },
        ],
        "route": {
            "rules": [
                {"inbound": ["in-ss2022"], "outbound": "out-ss2022"},
                {"inbound": ["in-vless"], "outbound": "out-vless"},
                {"inbound": ["in-hy2"], "outbound": "out-hy2"},
                {"inbound": ["in-anytls"], "outbound": "out-anytls"},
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

    protos = [
        ("socks5", f"{PAGT}:21001", socks_user, socks_pass),
        ("ss2022", f"{PSB}:10802", "", ""),
        ("vless-reality", f"{PSB}:10803", "", ""),
        ("hysteria2", f"{PSB}:10804", "", ""),
        ("anytls", f"{PSB}:10805", "", ""),
    ]
    results["agent"]["throughput"] = {}
    for pname, paddr, pu, pp in protos:
        results["agent"]["throughput"][pname] = {}
        for streams in [1, 32]:
            print(f"[perf1] Throughput {pname} ({streams} streams)...", flush=True)
            mbps_list, cpu_list, rss_list = [], [], []
            for r in range(RUNS):
                auth = f"-user {pu} -pass {pp}" if pu else ""
                s0 = read_proc_stats(PAGT)
                t0 = time.monotonic()
                out = sh(
                    f"docker run --rm --name {PLDG} --network {PNET} "
                    f"-v {REMOTE_DIR}/{PBIN}/perf1-loadgen:/usr/local/bin/perf1-loadgen:ro "
                    f"debian:bookworm-slim /usr/local/bin/perf1-loadgen throughput "
                    f"-proxy {paddr} {auth} -target {PSNK}:9002 -streams {streams} -dur 5s",
                    check=False,
                )
                dt = time.monotonic() - t0
                s1 = read_proc_stats(PAGT)
                cpu_pct = round(((s1["cpu_ticks"] - s0["cpu_ticks"]) / 100.0) / max(dt, 0.1) * 100.0, 2)
                try:
                    d = json.loads(out.splitlines()[-1])
                    mbps_list.append(d["MBps"])
                    cpu_list.append(cpu_pct)
                    rss_list.append(s1["rss_mb"])
                except Exception as e:
                    print(f"[perf1] WARN {pname} {streams}s run {r} failed: {out} ({e})", flush=True)
            results["agent"]["throughput"][pname][f"s{streams}"] = {
                "MBps": med(mbps_list),
                "agent_cpu_pct": med(cpu_list),
                "agent_rss_mb": med(rss_list),
            }
            if pname == "socks5" and streams == 32:
                p = subprocess.Popen(
                    f"docker run --rm --name {PLDG} --network {PNET} "
                    f"-v {REMOTE_DIR}/{PBIN}/perf1-loadgen:/usr/local/bin/perf1-loadgen:ro "
                    f"debian:bookworm-slim /usr/local/bin/perf1-loadgen throughput "
                    f"-proxy {paddr} -user {pu} -pass {pp} -target {PSNK}:9002 -streams 32 -dur 12s",
                    shell=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                time.sleep(1)
                fetch_pprof(PAGT, 6061, "profile", f"{WORK}/agent-32s-cpu.pb.gz", "seconds=8")
                p.wait()
                results["pprof_top10"]["agent_32s_cpu"] = pprof_top(f"{WORK}/agent-32s-cpu.pb.gz")

    sh(f"docker rm -f {PSB} {PSNK} >/dev/null 2>&1 || true", check=False)

    # 5. Post-disconnect RSS cooldown
    print(f"[perf1] Measuring Agent post-disconnect RSS over {COOLDOWN_SEC}s...", flush=True)
    cooldown_trace = []
    checkpoints = sorted(set(c for c in [0, 60, 180, COOLDOWN_SEC] if c <= COOLDOWN_SEC))
    t_start = time.monotonic()
    for cp in checkpoints:
        wait = cp - (time.monotonic() - t_start)
        if wait > 0:
            time.sleep(wait)
        st = read_proc_stats(PAGT)
        st["elapsed_sec"] = cp
        st["goroutines"] = pprof_goroutines(PAGT, 6061)
        st.update(pprof_heap_summary(PAGT, 6061))
        cooldown_trace.append(st)
    results["agent"]["post_disconnect"] = cooldown_trace

# ======================== MASTER BENCHMARKS ========================
if not SKIP_MASTER:
    print("[perf1] === Starting Master Benchmarks ===", flush=True)
    setup_net()
    start_master("master-only", 6060)
    time.sleep(3)

    # 1. Master Idle
    print("[perf1] Measuring Master Idle...", flush=True)
    m_idle = []
    for r in range(RUNS):
        s = sample_cpu_and_mem(PMST, 10)
        s["goroutines"] = pprof_goroutines(PMST, 6060)
        s.update(pprof_heap_summary(PMST, 6060))
        m_idle.append(s)
    fetch_pprof(PMST, 6060, "profile", f"{WORK}/master-idle-cpu.pb.gz", "seconds=10")
    fetch_pprof(PMST, 6060, "heap", f"{WORK}/master-idle-heap.pb.gz")
    results["master"]["idle"] = {
        "cpu_pct": med([x["cpu_pct"] for x in m_idle]),
        "rss_mb": med([x["rss_mb"] for x in m_idle]),
        "cgroup_mb": med([x["cgroup_mb"] for x in m_idle]),
        "heap_inuse_mb": med([x.get("heap_inuse_mb", 0) for x in m_idle]),
        "goroutines": med([x["goroutines"] for x in m_idle]),
    }
    results["pprof_top10"]["master_idle_cpu"] = pprof_top(f"{WORK}/master-idle-cpu.pb.gz")
    results["pprof_top10"]["master_idle_heap"] = pprof_top(f"{WORK}/master-idle-heap.pb.gz", "inuse_space")

    # 2. Master 20 nodes + 500 users continuous reporting + queries + subscriptions
    print("[perf1] Measuring Master 20 nodes + 500 users + queries + subscriptions...", flush=True)
    m_load_cpu, m_load_rss, m_load_heap, m_load_gr = [], [], [], []
    q_agg = {}
    for r in range(RUNS):
        setup_net()
        start_master(f"master-load-r{r}", 6060)
        p = subprocess.Popen(
            f"docker run --rm --name {PLDG} --network {PNET} "
            f"-v {REMOTE_DIR}/{PBIN}/perf1-loadgen:/usr/local/bin/perf1-loadgen:ro "
            f"debian:bookworm-slim /usr/local/bin/perf1-loadgen master-bench "
            f"-master http://{PMST}:8080 -pass {ADMIN_PASS} -nodes 20 -users 500 -dur 20s -report-interval 2s",
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for line in p.stdout:
            if "MASTER_SEEDED" in line:
                print(f"  run {r+1}: {line.strip()}", flush=True)
                break
        time.sleep(3)
        if r == 0:
            p_cpu = subprocess.Popen(
                f'docker run --rm --network container:{PMST} {GO_IMAGE} curl -fsS "http://127.0.0.1:6060/debug/pprof/profile?seconds=10" -o /dev/stdout > {WORK}/master-load-cpu.pb.gz',
                shell=True,
            )
            s = sample_cpu_and_mem(PMST, 10)
            p_cpu.wait()
            fetch_pprof(PMST, 6060, "heap", f"{WORK}/master-load-heap.pb.gz")
            fetch_pprof(PMST, 6060, "allocs", f"{WORK}/master-load-allocs.pb.gz")
        else:
            s = sample_cpu_and_mem(PMST, 10)
        s["goroutines"] = pprof_goroutines(PMST, 6060)
        s.update(pprof_heap_summary(PMST, 6060))
        m_load_cpu.append(s["cpu_pct"])
        m_load_rss.append(s["rss_mb"])
        m_load_heap.append(s.get("heap_inuse_mb", 0))
        m_load_gr.append(s["goroutines"])

        rest_out = p.stdout.read()
        p.wait()
        idx = rest_out.find("MASTER_BENCH_RESULT=")
        if idx >= 0:
            res = json.loads(rest_out[idx + len("MASTER_BENCH_RESULT=") :])
            for q in res.get("queries", []):
                q_agg.setdefault(q["name"], {"p50": [], "p95": []})
                q_agg[q["name"]]["p50"].append(q["p50_ms"])
                q_agg[q["name"]]["p95"].append(q["p95_ms"])

    results["master"]["load_20n_500u"] = {
        "cpu_pct": med(m_load_cpu),
        "rss_mb": med(m_load_rss),
        "heap_inuse_mb": med(m_load_heap),
        "goroutines": med(m_load_gr),
    }
    results["master"]["queries_ms"] = {
        k: {"p50_ms": med(v["p50"]), "p95_ms": med(v["p95"])} for k, v in q_agg.items()
    }
    results["pprof_top10"]["master_load_cpu"] = pprof_top(f"{WORK}/master-load-cpu.pb.gz")
    results["pprof_top10"]["master_load_heap"] = pprof_top(f"{WORK}/master-load-heap.pb.gz", "inuse_space")
    results["pprof_top10"]["master_load_allocs"] = pprof_top(f"{WORK}/master-load-allocs.pb.gz", "alloc_space")

with open(f"{WORK}/results.json", "w") as f:
    json.dump(results, f, indent=2)
print("[perf1] DONE! Summary saved to " + f"{WORK}/results.json", flush=True)
