#!/usr/bin/env python3
"""Run the same phase in Splunk (SPL) and Elastic (ES|QL) and save results + timings.

    python3 analysis/run_queries.py            # every phase that has a .spl or .esql file
    python3 analysis/run_queries.py 01 03      # only these phases
    RUNS=5 python3 analysis/run_queries.py 01  # timing runs per query (default 3, median kept)

Reads credentials from .env. Writes analysis/results/<phase>_<tool>.csv and timings.json
(both git-ignored). Standard library only.
"""
import base64
import csv
import json
import os
import re
import ssl
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "analysis" / "results"
SPLUNK_URL = os.environ.get("SPLUNK_URL", "https://localhost:8089")
ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
RUNS = int(os.environ.get("RUNS", "3"))
ESQL_MAX_ROWS = 10000  # ES|QL returns 1000 rows unless told otherwise; Splunk stats has no cap


def read_env():
    env = {}
    for line in (ROOT / ".env").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


ENV = read_env()
# Splunk's management port uses a self-signed certificate; it is bound to 127.0.0.1 only.
SPLUNK_TLS = ssl._create_unverified_context()


def basic_auth(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def spl_for_api(text):
    """Drop ``` comments ``` and add the implicit 'search' command the UI adds for you."""
    query = re.sub(r"```.*?```", " ", text, flags=re.S).strip()
    return query if query.startswith("|") else "search " + query


def esql_for_api(text):
    query = text.strip()
    if not re.search(r"\|\s*LIMIT\s+\d+", query, flags=re.I):
        query += f"\n| LIMIT {ESQL_MAX_ROWS}"
    return query


def run_splunk(text):
    form = urllib.parse.urlencode({
        "search": spl_for_api(text),
        "output_mode": "csv",
        "earliest_time": "0",      # data is from 2017: search all time
        "latest_time": "now",
    }).encode()
    headers = {"Authorization": basic_auth("admin", ENV["SPLUNK_PASSWORD"])}
    last_error = None
    for path in ("/services/search/v2/jobs/export", "/services/search/jobs/export"):
        req = urllib.request.Request(SPLUNK_URL + path, data=form, headers=headers)
        try:
            start = time.perf_counter()
            with urllib.request.urlopen(req, context=SPLUNK_TLS, timeout=900) as resp:
                body = resp.read().decode("utf-8")
            elapsed = time.perf_counter() - start
            rows = [r for r in csv.reader(body.splitlines()) if r]
            return rows, elapsed
        except urllib.error.HTTPError as err:
            last_error = err
            if err.code != 404:
                break
    raise RuntimeError(f"Splunk: HTTP {last_error.code} {last_error.read().decode()[:500]}")


def run_elastic(text):
    payload = json.dumps({"query": esql_for_api(text)}).encode()
    req = urllib.request.Request(
        ES_URL + "/_query?format=json",
        data=payload,
        headers={
            "Authorization": basic_auth("elastic", ENV["ELASTIC_PASSWORD"]),
            "Content-Type": "application/json",
        },
    )
    try:
        start = time.perf_counter()
        with urllib.request.urlopen(req, timeout=900) as resp:
            result = json.load(resp)
        elapsed = time.perf_counter() - start
    except urllib.error.HTTPError as err:
        raise RuntimeError(f"Elastic: HTTP {err.code} {err.read().decode()[:500]}") from None

    def cell(value):
        if value is None:
            return ""
        if isinstance(value, list):
            return ";".join(str(v) for v in value)
        return value

    rows = [[c["name"] for c in result["columns"]]]
    rows += [[cell(v) for v in row] for row in result["values"]]
    return rows, elapsed


TOOLS = (
    ("splunk", ROOT / "splunk" / "searches", "spl", run_splunk),
    ("elastic", ROOT / "elastic" / "esql", "esql", run_elastic),
)


def phases_from_args():
    if len(sys.argv) > 1:
        return [p.zfill(2) for p in sys.argv[1:]]
    found = set()
    for _, folder, ext, _ in TOOLS:
        found |= {f.name[:2] for f in folder.glob(f"[0-9][0-9]_*.{ext}")}
    return sorted(found)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    timings_file = OUT / "timings.json"
    timings = json.loads(timings_file.read_text()) if timings_file.exists() else {}
    failed = False

    for phase in phases_from_args():
        for tool, folder, ext, runner in TOOLS:
            query_file = next(iter(sorted(folder.glob(f"{phase}_*.{ext}"))), None)
            if query_file is None:
                print(f"[{phase}] {tool:7s} no query file, skipped")
                continue
            text = query_file.read_text()
            try:
                durations = []
                for _ in range(RUNS):
                    rows, elapsed = runner(text)
                    durations.append(elapsed)
            except RuntimeError as err:
                print(f"[{phase}] {tool:7s} ERROR {err}")
                failed = True
                continue
            out_csv = OUT / f"{phase}_{tool}.csv"
            with out_csv.open("w", newline="") as fh:
                csv.writer(fh).writerows(rows)
            median = statistics.median(durations)
            timings[f"{phase}_{tool}"] = {
                "query": str(query_file.relative_to(ROOT)),
                "rows": len(rows) - 1,
                "median_s": round(median, 3),
                "runs_s": [round(d, 3) for d in durations],
            }
            print(f"[{phase}] {tool:7s} {len(rows) - 1:6d} rows  median {median:6.2f}s  -> {out_csv.relative_to(ROOT)}")

    timings_file.write_text(json.dumps(timings, indent=2, sort_keys=True))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
