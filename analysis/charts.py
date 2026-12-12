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
          "03": "3 · Server roles", "04": "4 · Services", "05": "5 · Who talks to whom",
          "06": "6 · Timeline"}

STYLE = """
  .surface { fill: #ffffff; }
  .t1 { fill: #191919; } .t2 { fill: #666666; }
  .grid { stroke: #e6e6e6; } .axis { stroke: #c4c4c4; }
  .s1 { fill: #257de0; } .s2 { fill: #f47230; } .s3 { fill: #00b894; } .s4 { fill: #f2a600; }
  .l1 { stroke: #257de0; } .l2 { stroke: #f47230; } .l3 { stroke: #00b894; } .l4 { stroke: #f2a600; }
  @media (prefers-color-scheme: dark) {
    .surface { fill: #191919; }
    .t1 { fill: #efefef; } .t2 { fill: #9c9c9c; }
    .grid { stroke: #2e2e2e; } .axis { stroke: #4a4a4a; }
    .s1 { fill: #338ced; } .s2 { fill: #e76624; } .s3 { fill: #00a888; } .s4 { fill: #d28e05; }
    .l1 { stroke: #338ced; } .l2 { stroke: #e76624; } .l3 { stroke: #00a888; } .l4 { stroke: #d28e05; }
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


# ---------------------------------------------------------------- stacked bars and lines

def svg_open(w, h, title, subtitle, desc):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            f'role="img" aria-labelledby="title desc">',
            f'<title id="title">{escape(title)}</title>', f'<desc id="desc">{escape(desc)}</desc>',
            f"<style>{STYLE}</style>",
            f'<rect class="surface" x="0" y="0" width="{w}" height="{h}" rx="8"/>',
            f'<text class="t1" x="16" y="28" font-size="16" font-weight="600">{escape(title)}</text>',
            f'<text class="t2" x="16" y="48" font-size="12.5">{escape(subtitle)}</text>']


def legend(out, items, y=58):
    lx = 16
    for slot, label in items:
        out.append(f'<rect class="s{slot}" x="{lx}" y="{y}" width="10" height="10" rx="2"/>')
        out.append(f'<text class="t2" x="{lx + 15}" y="{y + 9}" font-size="12">{escape(label)}</text>')
        lx += 15 + 7 * len(label) + 22


def stacked_hbar(path, title, subtitle, categories, parts, values, fmt_total):
    """categories: [label]; parts: [(slot, name)]; values: [[v per part] per category]."""
    top, rowh = 82, BAR + 10
    H = top + len(categories) * rowh + 34
    x0 = LABEL_W
    totals = [sum(v) for v in values]
    vmax, step = nice_max(max(totals) or 1)
    sx = lambda v: PLOT_W * v / vmax
    desc = "; ".join(f"{c}: " + ", ".join(f"{n} {v:,}" for (_, n), v in zip(parts, vals))
                     for c, vals in zip(categories, values))
    out = svg_open(W, H, title, subtitle, desc)
    legend(out, parts)
    plot_bottom = top + len(categories) * rowh - 6
    v = 0.0
    while v <= vmax + 1e-9:
        x = x0 + sx(v)
        out.append(f'<line class="grid" x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{plot_bottom + 4}" stroke-width="1"/>')
        out.append(f'<text class="t2" x="{x:.1f}" y="{plot_bottom + 20}" font-size="11" text-anchor="middle">{v / 1000:g}k</text>'
                   if vmax >= 2000 else
                   f'<text class="t2" x="{x:.1f}" y="{plot_bottom + 20}" font-size="11" text-anchor="middle">{v:g}</text>')
        v += step
    out.append(f'<line class="axis" x1="{x0}" y1="{top - 6}" x2="{x0}" y2="{plot_bottom + 4}" stroke-width="1"/>')
    for i, (cat, vals) in enumerate(zip(categories, values)):
        y = top + i * rowh
        out.append(f'<text class="t1" x="{x0 - 12}" y="{y + BAR / 2 + 4.5:.1f}" font-size="12" text-anchor="end">{escape(cat)}</text>')
        x = x0
        drawn = [(slot, name, val) for (slot, name), val in zip(parts, vals) if sx(val) >= 1]
        for k, (slot, name, val) in enumerate(drawn):
            w = sx(val)
            last = k == len(drawn) - 1
            seg_w = w if last else max(w - GAP, 0.5)   # 2px surface gap between segments
            shape = (f'<path class="s{slot}" d="{bar_path(x, y, seg_w, BAR)}">' if last else
                     f'<rect class="s{slot}" x="{x:.1f}" y="{y}" width="{seg_w:.1f}" height="{BAR}">')
            out.append(shape + f'<title>{escape(f"{cat} · {name}: {val:,}")}</title>' + ("</path>" if last else "</rect>"))
            x += w
        out.append(f'<text class="t1" x="{x0 + sx(totals[i]) + 6:.1f}" y="{y + BAR / 2 + 4:.1f}" font-size="11.5">{escape(fmt_total(vals))}</text>')
    out.append("</svg>")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out) + "\n")
    return path


def line_chart(path, title, subtitle, xs, series, x_label_every=10):
    """xs: [str]; series: [(slot, name, [values])]. End labels name each line."""
    LW = 720
    left, right, top = 56, 110, 82
    plot_w, plot_h = LW - left - right, 220
    H = top + plot_h + 40
    vmax, step = nice_max(max(max(v) for _, _, v in series) or 1)
    sx = lambda i: left + plot_w * i / max(len(xs) - 1, 1)
    sy = lambda v: top + plot_h - plot_h * v / vmax
    desc = "; ".join(f"{n}: min {min(v):,}, max {max(v):,} connections per minute" for _, n, v in series)
    out = svg_open(LW, H, title, subtitle, desc)
    legend(out, [(slot, name) for slot, name, _ in series])
    v = 0.0
    while v <= vmax + 1e-9:
        y = sy(v)
        out.append(f'<line class="grid" x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" y2="{y:.1f}" stroke-width="1"/>')
        out.append(f'<text class="t2" x="{left - 8}" y="{y + 4:.1f}" font-size="11" text-anchor="end">{v:,.0f}</text>')
        v += step
    for i, x in enumerate(xs):
        if i % x_label_every == 0 or i == len(xs) - 1:
            out.append(f'<text class="t2" x="{sx(i):.1f}" y="{top + plot_h + 18}" font-size="11" text-anchor="middle">{escape(x[-5:])}</text>')
    out.append(f'<text class="t2" x="{left + plot_w / 2:.1f}" y="{top + plot_h + 34}" font-size="11" text-anchor="middle">UTC, 2017-07-03</text>')
    # end labels: sorted by value, nudged apart, with a connector when moved
    ends = sorted(((sy(vals[-1]), slot, name) for slot, name, vals in series), key=lambda t: t[0])
    placed, last_y = [], -1e9
    for y, slot, name in ends:
        ly = max(y, last_y + 14)
        placed.append((y, ly, slot, name))
        last_y = ly
    for slot, name, vals in series:
        pts = " ".join(f"{sx(i):.1f},{sy(v):.1f}" for i, v in enumerate(vals))
        out.append(f'<polyline class="l{slot}" fill="none" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" points="{pts}">'
                   f'<title>{escape(name)}</title></polyline>')
    for y, ly, slot, name in placed:
        ex = left + plot_w
        if abs(ly - y) > 1:
            out.append(f'<line class="axis" x1="{ex + 3}" y1="{y:.1f}" x2="{ex + 9}" y2="{ly:.1f}" stroke-width="1"/>')
        out.append(f'<text class="t1" x="{ex + 12}" y="{ly + 4:.1f}" font-size="11.5">{escape(name)}</text>')
    out.append("</svg>")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out) + "\n")
    return path


def first_tool_rows(phase):
    res = compare.load_results(phase)
    for tool in SERIES:
        if tool in res:
            return res[tool]
    return None


def host_label(ip, gt):
    return f"{gt[ip]['hostname']} · {ip}" if ip in gt else f"(not in list) · {ip}"


def chart_host_activity():
    rows = first_tool_rows("01")
    if not rows:
        return None
    gt = compare.ground_truth()
    hosts = [r for r in rows if compare.is_internal(r["ip"]) and r["ip"] not in compare.NOT_HOSTS]
    hosts.sort(key=lambda r: -int(float(r["conns"])))
    vals = [[int(float(r["as_orig"])), int(float(r["as_resp"]))] for r in hosts]
    return stacked_hbar(IMG / "host_activity.svg", "Connections per internal host",
                        "Phase 1. Initiated vs. received; identical in Splunk and Elastic",
                        [host_label(r["ip"], gt) for r in hosts], [(1, "Initiated"), (2, "Received")], vals,
                        lambda v: f"{sum(v):,}")


def chart_internal_external():
    rows = first_tool_rows("05")
    if not rows:
        return None
    gt = compare.ground_truth()
    per = {}
    for r in rows:
        src, dst, n = r["src"], r["dst"], int(float(r["conns"]))
        bucket = 2 if dst == "external" else 3 if dst == "broadcast" else 0
        per.setdefault(src, [0, 0, 0, 0])[bucket if bucket else 1] += n
    order = sorted(per, key=lambda ip: -sum(per[ip]))
    vals = [[per[ip][1], per[ip][2], per[ip][3]] for ip in order]
    return stacked_hbar(IMG / "internal_external.svg", "Where each host's connections go",
                        "Phase 5. Connections initiated by each internal host, by destination",
                        [host_label(ip, gt) for ip in order],
                        [(1, "Internal host"), (2, "Internet"), (3, "Broadcast / multicast")], vals,
                        lambda v: f"{(v[1] / sum(v) if sum(v) else 0):.0%} Internet")


def chart_services():
    rows = first_tool_rows("04")
    if not rows:
        return None
    from collections import Counter
    total = Counter()
    for r in rows:
        total[r["service"]] += int(float(r["conns"]))
    top = total.most_common(8)
    rest = sum(total.values()) - sum(n for _, n in top)
    if rest:
        top.append(("other", rest))
    same = compare.agreement("04", ["service", "proto"], "conns") or ""
    sub = "Phase 4. Connections per Zeek-detected service" + ("; identical in Splunk and Elastic" if "identical" in same else "")
    return hbar_chart(IMG / "services.svg", "Which services the network uses", sub,
                      [s for s, _ in top], [("s1", "Connections", [n for _, n in top], [f"{n:,}" for _, n in top])],
                      fmt=lambda v: f"{v:,.0f}", ticks_fmt=lambda v: f"{v / 1000:g}k")


def chart_timeline():
    rows = first_tool_rows("06")
    if not rows:
        return None
    from collections import Counter, defaultdict
    per = defaultdict(Counter)
    totals = Counter()
    for r in rows:
        per[r["minute"]][r["service"]] += int(float(r["conns"]))
        totals[r["service"]] += int(float(r["conns"]))
    minutes = sorted(per)
    top = [s for s, _ in totals.most_common(3)]
    series = [(i + 1, s, [per[m][s] for m in minutes]) for i, s in enumerate(top)]
    series.append((4, "other", [sum(n for s, n in per[m].items() if s not in top) for m in minutes]))
    same = compare.agreement("06", ["minute", "service"], "conns") or ""
    sub = "Phase 6. Connections per minute by service" + ("; identical in Splunk and Elastic" if "identical" in same else "")
    return line_chart(IMG / "timeline.svg", "Network activity over the hour", sub, minutes, series)



def main():
    made = [p for p in (chart_events(), chart_query_times(), chart_accuracy(), chart_host_activity(),
                    chart_internal_external(), chart_services(), chart_timeline()) if p]
    for p in made:
        print(f"[+] {p.relative_to(ROOT)}")
    if not made:
        print("[!] No results yet: run analysis/run_queries.py and analysis/compare.py first.")


if __name__ == "__main__":
    main()
