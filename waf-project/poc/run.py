#!/usr/bin/env python3
"""WAF PoC runner: 28 cases from the v2.0 plan.

Usage:
  python run.py --dry-run
  python run.py --base https://waf-lab.example --report result.json
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BLOCK = {400, 403, 406, 418, 501}
CHALLENGE_MARKERS = ["challenge", "cf-chl", "verify you are human", "安全验证", "验证码", "人机"]


def send(base, case, timeout):
    url = base.rstrip("/") + case["path"]
    body = case.get("body")
    data = body.encode("utf-8") if body else None
    req = urllib.request.Request(url, data=data, method=case.get("method", "GET"))
    for k, v in case.get("headers", {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536).decode("utf-8", "ignore")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(65536).decode("utf-8", "ignore")
    except Exception as exc:
        return 0, "ERROR " + type(exc).__name__


def classify(status, body):
    if status == 0:
        return "error"
    if status == 429:
        return "ratelimited"
    if status in BLOCK:
        return "blocked"
    low = body.lower()
    for marker in CHALLENGE_MARKERS:
        if marker in low:
            return "challenged"
    if 200 <= status < 400:
        return "allowed"
    return "other"


def verdict(case, actuals):
    accept = case["accept"]
    if accept == ["any"]:
        return "PASS"
    hits = [a for a in actuals if a in accept]
    if len(hits) == len(actuals):
        return "PASS"
    if hits:
        return "PARTIAL"
    return "FAIL"


def run_case(base, case, timeout):
    n = int(case.get("repeat", 1))
    if n <= 1:
        status, body = send(base, case, timeout)
        return [classify(status, body)], [status]
    with ThreadPoolExecutor(max_workers=min(20, n)) as pool:
        futures = [pool.submit(send, base, case, timeout) for _ in range(n)]
        results = [f.result() for f in futures]
    return [classify(s, b) for s, b in results], [s for s, b in results]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="https://target.example")
    ap.add_argument("--cases", default="cases.json")
    ap.add_argument("--report", default="")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    with open(args.cases, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    cases = doc["cases"]

    if args.dry_run:
        print("case_id  gate  repeat  method  path")
        for c in cases:
            print("%-7s  %-4s  %-6d  %-6s  %s" % (c["id"], "GATE" if c["gate"] else "-", c["repeat"], c["method"], c["path"]))
        gates = [c["id"] for c in cases if c["gate"]]
        print("total=%d gates=%d accept_domains=%s" % (len(cases), len(gates), ",".join(sorted({a for c in cases for a in c["accept"]}))))
        return 0

    out = []
    score = 0
    gate_fail = []
    started = time.time()
    for c in cases:
        actuals, statuses = run_case(args.base, c, args.timeout)
        v = verdict(c, actuals)
        pts = 2 if v == "PASS" else (1 if v == "PARTIAL" else 0)
        score += pts
        if c["gate"] and v != "PASS":
            gate_fail.append(c["id"])
        summary = {}
        for a in actuals:
            summary[a] = summary.get(a, 0) + 1
        out.append({"id": c["id"], "name": c["name"], "gate": c["gate"], "verdict": v, "points": pts,
                    "actual": summary, "status_sample": statuses[:5], "note": c["note"]})
        print("%-7s %-8s %-5s %s" % (c["id"], summary, v, c["name"]))

    total = len(cases) * 2
    pct = round(score * 100.0 / total, 1)
    report = {"base": args.base, "elapsed_s": round(time.time() - started, 1),
              "score": score, "max": total, "percent": pct,
              "gate_failed": gate_fail, "gate_pass": not gate_fail, "cases": out}
    print("score=%d/%d (%.1f%%) gate=%s" % (score, total, pct, "PASS" if not gate_fail else "FAIL " + ",".join(gate_fail)))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
        print("report written:", args.report)
    return 0 if not gate_fail else 2


if __name__ == "__main__":
    sys.exit(main())
