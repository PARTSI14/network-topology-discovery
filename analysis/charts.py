#!/usr/bin/env python3
"""Draw the README charts as static SVGs (light + dark via prefers-color-scheme).

    python3 analysis/run_queries.py && python3 analysis/compare.py && python3 analysis/charts.py

Reads analysis/results/ and zeek/logs/expected_counts.csv, writes docs/images/*.svg.
Standard library only. Every bar carries its value, so nothing is read from colour alone.
"""
import csv
import json
from html import escape
from pathlib import Path

import compare  # same folder: loaders and scoring helpers

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "analysis" / "results"
IMG = ROOT / "docs" / "images"

SERIES = {"splunk": ("Splunk", 1), "elastic": ("Elastic", 2)}  # tool -> (label, categorical slot)
PHASES = {"00": "0 · Data inventory", "01": "1 · Host discovery", "02": "2 · Subnets",
          "03": "3 · Server roles", "05": "5 · Who talks to whom"}

STYLE = """
  .surface { fill: #ffffff; }
  .t1 { fill: #191919; } .t2 { fill: #666666; }
  .grid { stroke: #e6e6e6; } .axis { stroke: #c4c4c4; }
  .s1 { fill: #257de0; } .s2 { fill: #f47230; }
  @media (prefers-color-scheme: dark) {
    .surface { fill: #191919; }
    .t1 { fill: #efefef; } .t2 { fill: #9c9c9c; }
    .grid { stroke: #2e2e2e; } .axis { stroke: #4a4a4a; }
    .s1 { fill: #338ced; } .s2 { fill: #e76624; }
  }
  text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
"""

BAR = 18          # bar thickness (<= 24)
GAP = 2           # surface gap between touching bars
GROUP_GAP = 22    # air between categories
LABEL_W = 190     # left column for category names
PLOT_W = 430
VALUE_W = 90      # room right of the longest bar for its value
W = LABEL_W + PLOT_W + VALUE_W + 24


def bar_path(x, y, w, h, r=4):
    """Horizontal bar: square at the baseline (left), 4px rounded data end (right)."""
    if w <= 0:
        return ""
    r = min(r, w, h / 2)
    return (f"M{x:.1f},{y:.1f} H{x + w - r:.1f} Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} "
            f"V{y + h - r:.1f} Q{x + w:.1f},{y + h:.1f} {x + w - r:.1f},{y + h:.1f} H{x:.1f} Z")


def nice_max(v):
    """Axis end and tick step: 3-6 ticks of 1/2/2.5/5 x 10^k, just above the data."""
    import math
    for k in range(int(math.floor(math.log10(v))) - 1, int(math.floor(math.log10(v))) + 2):
        for m in (1, 2, 2.5, 5):
            step = m * 10 ** k
            n = math.ceil(v / step - 1e-9)
            if 3 <= n <= 6:
                return n * step, step
    return v, v / 5


def hbar_chart(path, title, subtitle, categories, series, fmt, vmax=None, ticks_fmt=None):
    """categories: [label]; series: [(css_slot, legend_label, [values], [value_labels])]."""
    n_s = len(series)
    group_h = n_s * BAR + (n_s - 1) * GAP
    top = 78 if n_s > 1 else 64
    plot_h = len(categories) * group_h + (len(categories) - 1) * GROUP_GAP
    H = top + plot_h + 44
    x0 = LABEL_W
    data_max = max(v for _, _, vals, _ in series for v in vals) or 1
    vmax, step = (vmax, vmax / 5) if vmax else nice_max(data_max)
    sx = lambda v: x0 + PLOT_W * v / vmax

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
           f'role="img" aria-labelledby="title desc">',
           f"<title id=\"title\">{escape(title)}</title>",
           f"<desc id=\"desc\">{escape(subtitle)}. "
           + escape("; ".join(f"{c}: " + ", ".join(f"{lab} {vl[i]}" for _, lab, _, vl in series)
                              for i, c in enumerate(categories))) + "</desc>",
           f"<style>{STYLE}</style>",
           f'<rect class="surface" x="0" y="0" width="{W}" height="{H}" rx="8"/>',
           f'<text class="t1" x="16" y="28" font-size="16" font-weight="600">{escape(title)}</text>',
           f'<text class="t2" x="16" y="48" font-size="12.5">{escape(subtitle)}</text>']

    if n_s > 1:  # legend, one row, above the plot
        lx = 16
        for slot, label, _, _ in series:
            out.append(f'<rect class="{slot}" x="{lx}" y="{58}" width="10" height="10" rx="2"/>')
            out.append(f'<text class="t2" x="{lx + 15}" y="{67}" font-size="12">{escape(label)}</text>')
            lx += 15 + 8 * len(label) + 22

    # gridlines + tick labels
    v = 0.0
    while v <= vmax + 1e-9:
        x = sx(v)
        out.append(f'<line class="grid" x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{top + plot_h + 4}" stroke-width="1"/>')
        out.append(f'<text class="t2" x="{x:.1f}" y="{top + plot_h + 20}" font-size="11" text-anchor="middle">'
                   f'{escape((ticks_fmt or fmt)(v))}</text>')
        v += step
    out.append(f'<line class="axis" x1="{x0}" y1="{top - 6}" x2="{x0}" y2="{top + plot_h + 4}" stroke-width="1"/>')

    for i, cat in enumerate(categories):
        gy = top + i * (group_h + GROUP_GAP)
        out.append(f'<text class="t1" x="{x0 - 12}" y="{gy + group_h / 2 + 4.5:.1f}" font-size="12.5" '
                   f'text-anchor="end">{escape(cat)}</text>')
        for j, (slot, label, vals, vlabels) in enumerate(series):
            y = gy + j * (BAR + GAP)
            w = sx(vals[i]) - x0
            out.append(f'<path class="{slot}" d="{bar_path(x0, y, w, BAR)}"><title>{escape(f"{cat} · {label}: {vlabels[i]}")}</title></path>')
            out.append(f'<text class="t1" x="{x0 + max(w, 0) + 6:.1f}" y="{y + BAR / 2 + 4:.1f}" font-size="11.5">'
                       f'{escape(vlabels[i])}</text>')
    out.append("</svg>")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out) + "\n")
    return path


def chart_query_times():
    times = compare.timings()
    phases = [p for p in PHASES if all(f"{p}_{t}" in times for t in SERIES)]
    if not phases:
        return None
    series = []
    for tool, (label, slot) in SERIES.items():
        vals = [times[f"{p}_{tool}"]["median_s"] for p in phases]
        series.append((f"s{slot}", label, vals, [f"{v:.2f} s" for v in vals]))
    runs = len(next(iter(times.values())).get("runs_s", [])) or 3
    return hbar_chart(IMG / "query_times.svg", "Median query time per phase",
                      f"Seconds, median of {runs} runs, lower is better. Same Zeek data in both tools",
                      [PHASES[p] for p in phases], series, fmt=lambda v: f"{v:.2f} s",
                      ticks_fmt=lambda v: f"{v:g} s")


def accuracy_rows(tool, gt):
    """(metric label, hits, total) for one tool, using compare.py's definitions."""
    rows = []
    r01 = compare.load_results("01").get(tool)
    if r01:
        ips = {r["ip"] for r in r01}
        rows.append(("Hosts found (phase 1)", len(set(gt) & ips), len(gt)))
    r02 = compare.load_results("02").get(tool)
    if r02:
        import ipaddress
        expected = {str(ipaddress.ip_network(ip + "/24", strict=False)) for ip in gt}
        rows.append(("Subnets found (phase 2)", len({r["subnet"] for r in r02} & expected), len(expected)))
    r03 = compare.load_results("03").get(tool)
    if r03:
        pred = {r["ip"]: r["role"] for r in r03}
        servers = {ip: r["role"] for ip, r in gt.items() if r["role"] in compare.GT_SERVER_ROLES}
        detected = [ip for ip in servers if ip in pred]
        correct = [ip for ip in detected if compare.role_matches(servers[ip], pred[ip])]
        rows.append(("Servers detected (phase 3)", len(detected), len(servers)))
        rows.append(("Correct role, of detected", len(correct), len(detected)))
    return rows


def chart_accuracy():
    gt = compare.ground_truth()
    per_tool = {t: accuracy_rows(t, gt) for t in SERIES}
    if not all(per_tool.values()):
        return None
    labels = [m for m, _, _ in per_tool["splunk"]]
    series = []
    for tool, (label, slot) in SERIES.items():
        rows = per_tool[tool]
        vals = [100 * h / t if t else 0 for _, h, t in rows]
        series.append((f"s{slot}", label, vals, [f"{h} / {t}" for _, h, t in rows]))
    same = all(a == b for a, b in zip(per_tool["splunk"], per_tool["elastic"]))
    sub = ("Share of the ground truth recovered. Both tools score identically" if same
           else "Share of the ground truth recovered")
    return hbar_chart(IMG / "accuracy.svg", "Topology recovered vs. the ground truth", sub,
                      labels, series, fmt=lambda v: f"{v:.0f}%", vmax=100)


def chart_events():
    path = ROOT / "zeek" / "logs" / "expected_counts.csv"
    inv = compare.load_results("00")
    if not path.exists():
        return None
    with path.open() as fh:
        expected = {row[0]: int(row[1]) for row in csv.reader(fh) if len(row) == 2}
    names = sorted(expected, key=lambda k: -expected[k])
    vals = [expected[n] for n in names]
    match = ""
    if len(inv) == 2:
        sp = {r["sourcetype"].split(":")[1]: int(float(r["events"])) for r in inv["splunk"]}
        el = {r["event.dataset"].split(".")[1].replace("connection", "conn"): int(float(r["events"])) for r in inv["elastic"]}
        if all(sp.get(n) == expected[n] == el.get(n) for n in names):
            match = ". Splunk and Elastic indexed exactly these counts"
    return hbar_chart(IMG / "events.svg", "Zeek events per log, 1 hour of CIC-IDS2017 Monday",
                      f"{sum(vals):,} events in total{match}",
                      [f"{n}.log" for n in names],
                      [("s1", "Events", vals, [f"{v:,}" for v in vals])],
                      fmt=lambda v: f"{v:,.0f}", ticks_fmt=lambda v: f"{v / 1000:g}k")


def main():
    made = [p for p in (chart_events(), chart_query_times(), chart_accuracy()) if p]
    for p in made:
        print(f"[+] {p.relative_to(ROOT)}")
    if not made:
        print("[!] No results yet: run analysis/run_queries.py and analysis/compare.py first.")


if __name__ == "__main__":
    main()
