#!/usr/bin/env bash
# ZProxy 多槽位并发回归执行器（R2）。
# 用法：
#   scripts/dev/regress.sh                  # 跑 scripts/dev/e2e-*.sh 全部
#   scripts/dev/regress.sh m1 m4 x2         # 仅跑指定若干个（也可写 e2e-m1 或 e2e-m1.sh）
#   scripts/dev/regress.sh --list [args...] # 仅列出将要执行的脚本与槽位模式
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export ZPROXY_REGRESS_ROOT="$ROOT"

exec python3 - "$@" <<'PY'
import glob
import os
import re
import signal
import subprocess
import sys
import time
from datetime import datetime

ROOT = os.environ["ZPROXY_REGRESS_ROOT"]
DEV_DIR = os.path.join(ROOT, "scripts", "dev")
MAX_TOTAL = 3


def normalize_name(raw: str) -> str:
    s = raw.strip()
    s = os.path.basename(s)
    if s.endswith(".sh"):
        s = s[:-3]
    if s.startswith("e2e-"):
        s = s[4:]
    return s


def is_slot_aware(path: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            head = f.read(4096)
        return re.search(r"^\s*(?:export\s+)?ZPROXY_SLOT_AWARE=1\b", head, re.M) is not None
    except OSError:
        return False


def discover_scripts(args):
    list_only = False
    selected = []
    for a in args:
        if a in ("--list", "-l"):
            list_only = True
        elif a in ("-h", "--help"):
            print("Usage: scripts/dev/regress.sh [--list] [name...]")
            print("  Default: run all scripts/dev/e2e-*.sh")
            print("  Example: scripts/dev/regress.sh m1 m2 m3 f4")
            sys.exit(0)
        else:
            selected.append(a)

    items = []
    if not selected:
        for p in sorted(glob.glob(os.path.join(DEV_DIR, "e2e-*.sh"))):
            name = normalize_name(p)
            items.append({
                "name": name,
                "path": p,
                "exists": True,
                "slot_aware": is_slot_aware(p),
            })
    else:
        seen = set()
        for raw in selected:
            name = normalize_name(raw)
            if not name or name in seen:
                continue
            seen.add(name)
            p = os.path.join(DEV_DIR, f"e2e-{name}.sh")
            exists = os.path.isfile(p)
            items.append({
                "name": name,
                "path": p,
                "exists": exists,
                "slot_aware": is_slot_aware(p) if exists else False,
            })
    return list_only, items


def fmt_dur(sec: float) -> str:
    s = int(round(sec))
    if s < 60:
        return f"{s}s"
    return f"{s // 60}m{s % 60:02d}s"


def parse_log_meta(log_path: str, slot_aware: bool):
    slot = "-"
    note = ""
    tail_lines = []
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        for line in lines:
            m = re.search(r"已获得测试环境槽位\s+([0-9]+)", line)
            if m:
                slot = m.group(1)
            elif "已获得测试环境锁" in line and slot == "-":
                slot = "0"
            if line.startswith("NOTE:"):
                note = line[len("NOTE:"):].strip()
        tail_lines = lines[-30:]
    except OSError:
        pass
    if slot == "-" and not slot_aware:
        slot = "0"
    return slot, note, tail_lines


def main():
    list_only, items = discover_scripts(sys.argv[1:])
    if not items:
        print("No e2e scripts matched.", file=sys.stderr)
        sys.exit(1)

    if list_only:
        print(f"{'NAME':<12} {'MODE':<14} {'SCRIPT'}")
        for it in items:
            mode = "slot-aware" if it["slot_aware"] else ("missing" if not it["exists"] else "slot-0-only")
            rel = os.path.relpath(it["path"], ROOT)
            print(f"{it['name']:<12} {mode:<14} {rel}")
        print(f"Total: {len(items)} script(s)")
        sys.exit(0)

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    log_dir = os.path.join(ROOT, ".devdata", "regress", ts)
    os.makedirs(log_dir, exist_ok=True)
    rel_log_dir = os.path.relpath(log_dir, ROOT)

    print(f"[regress] starting {len(items)} e2e script(s), max_concurrency={MAX_TOTAL}, logs={rel_log_dir}/", flush=True)

    # Separate queues: slot-0-only (serial) vs slot-aware (up to 3 concurrent)
    results = {}
    q_legacy = []
    q_aware = []
    for it in items:
        log_path = os.path.join(log_dir, f"{it['name']}.log")
        it["log_path"] = log_path
        if not it["exists"]:
            msg = f"ERROR: script not found: {os.path.relpath(it['path'], ROOT)}\n"
            with open(log_path, "w", encoding="utf-8") as f:
                f.write(msg)
            print(f"[FAIL] {it['name']:<10} (0s)  script not found: {os.path.relpath(it['path'], ROOT)}", flush=True)
            results[it["name"]] = {
                "name": it["name"],
                "slot": "-",
                "status": "FAIL",
                "elapsed": 0.0,
                "note": "script not found",
                "log_path": log_path,
                "tail": [msg.strip()],
            }
        elif it["slot_aware"]:
            q_aware.append(it)
        else:
            q_legacy.append(it)

    running = []  # list of dicts: {item, proc, fp, start}
    interrupted = False

    def kill_all_children():
        for r in list(running):
            proc = r["proc"]
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            if all(r["proc"].poll() is not None for r in running):
                break
            time.sleep(0.1)
        for r in list(running):
            proc = r["proc"]
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        for r in list(running):
            try:
                r["proc"].wait(timeout=2)
            except Exception:
                pass
            try:
                r["fp"].close()
            except Exception:
                pass

    def handle_sig(signum, _frame):
        nonlocal interrupted
        interrupted = True
        print(f"\n[regress] caught signal {signum}, terminating {len(running)} running child process group(s)...", file=sys.stderr, flush=True)
        kill_all_children()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    t_wall0 = time.monotonic()

    def start_item(it):
        fp = open(it["log_path"], "w", encoding="utf-8")
        proc = subprocess.Popen(
            ["bash", it["path"]],
            cwd=ROOT,
            stdout=fp,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        mode = "slot-aware" if it["slot_aware"] else "slot-0"
        print(f"[START] {it['name']:<10} ({mode}, pid={proc.pid})", flush=True)
        running.append({
            "item": it,
            "proc": proc,
            "fp": fp,
            "start": time.monotonic(),
        })

    try:
        while q_legacy or q_aware or running:
            # Launch new jobs respecting total concurrency <= MAX_TOTAL and <= 1 legacy (slot-0) job
            while len(running) < MAX_TOTAL:
                legacy_active = any(not r["item"]["slot_aware"] for r in running)
                if q_legacy and not legacy_active:
                    start_item(q_legacy.pop(0))
                elif q_aware:
                    start_item(q_aware.pop(0))
                else:
                    break

            # Poll running jobs
            still = []
            finished_any = False
            for r in running:
                rc = r["proc"].poll()
                if rc is None:
                    still.append(r)
                    continue
                finished_any = True
                elapsed = time.monotonic() - r["start"]
                try:
                    r["fp"].close()
                except Exception:
                    pass
                it = r["item"]
                slot, note, tail = parse_log_meta(it["log_path"], it["slot_aware"])
                status = "PASS" if rc == 0 else "FAIL"
                # macOS 自带 bash 3.2 在 set -u 触发未定义变量且设有 EXIT trap 时会以 0 退出，
                # 脚本实际中途崩溃，不能记为通过。
                if status == "PASS" and any(
                    re.search(r"e2e-[\w-]+\.sh: line \d+: .*unbound variable", ln) for ln in tail
                ):
                    status = "FAIL"
                    note = (note + "; " if note else "") + "unbound variable"
                extra = f"  [{note}]" if note else ""
                print(f"[{status}] {it['name']:<10} slot={slot} ({fmt_dur(elapsed)}){extra}", flush=True)
                results[it["name"]] = {
                    "name": it["name"],
                    "slot": slot,
                    "status": status,
                    "elapsed": elapsed,
                    "note": note,
                    "log_path": it["log_path"],
                    "tail": tail,
                }
            running = still
            if not finished_any and running:
                time.sleep(0.5)
    finally:
        if running and not interrupted:
            kill_all_children()

    wall_sec = time.monotonic() - t_wall0
    sum_sec = sum(results[it["name"]]["elapsed"] for it in items if it["name"] in results)
    passed = sum(1 for it in items if results.get(it["name"], {}).get("status") == "PASS")
    failed_items = [results[it["name"]] for it in items if results.get(it["name"], {}).get("status") != "PASS"]

    print("")
    print("=== REGRESS SUMMARY ===")
    print(f"{'NAME':<12} {'SLOT':<6} {'RESULT':<8} {'DURATION':<10} {'NOTE'}")
    print("-" * 68)
    for it in items:
        res = results[it["name"]]
        print(f"{res['name']:<12} {res['slot']:<6} {res['status']:<8} {fmt_dur(res['elapsed']):<10} {res['note']}")
    print("-" * 68)
    print(f"Passed: {passed}/{len(items)}  |  Wall: {fmt_dur(wall_sec)}  |  Serial sum: {fmt_dur(sum_sec)}  |  Logs: {rel_log_dir}/")

    if failed_items:
        print("")
        print("=== FAILED LOG TAILS (last 30 lines) ===")
        for res in failed_items:
            rel_p = os.path.relpath(res["log_path"], ROOT)
            print(f"\n--- {res['name']} ({rel_p}) ---")
            for line in res["tail"]:
                print(line)
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
PY
