#!/usr/bin/env python3
"""Score Splunk and Elastic results against analysis/ground_truth.csv.

    python3 analysis/run_queries.py 01 && python3 analysis/compare.py

Writes analysis/results/scores.md and docs/results.md (scores + Mermaid topology diagrams).
Phase 1: host recall. Phase 2: subnets found vs ground-truth /24s.
Phase 3: server detection and role accuracy. Phases 4-6: services, talkers, timeline; both tools compared.
"""
import csv
import ipaddress
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "analysis" / "results"
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("192.168.10.0/24", "172.16.0.0/16")]
NOT_HOSTS = {"192.168.10.255", "192.168.10.0", "255.255.255.255"}
TOOLS = ("splunk", "elastic")


def is_internal(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in INTERNAL_NETS)


def load_csv(path):
    with path.open(newline="") as fh:
        return list(csv.DictReader(fh))


def ground_truth():
    rows = [r for r in load_csv(ROOT / "analysis" / "ground_truth.csv") if r["ip"] and not r["ip"].startswith("#")]
    return {r["ip"]: r for r in rows}


def timings():
    path = RES / "timings.json"
    return json.loads(path.read_text()) if path.exists() else {}


def score_phase_01(gt, times):
    lines = ["## Phase 1: Which hosts exist?", ""]
    found = {}
    for tool in TOOLS:
        path = RES / f"01_{tool}.csv"
        if path.exists():
            found[tool] = {r["ip"] for r in load_csv(path) if r.get("ip")}
    if not found:
        return lines + ["_No results yet: run `python3 analysis/run_queries.py 01`._", ""]

    lines += [
        "| Tool | Ground-truth hosts found | Host recall | Internal IPs (all) | Internal IPs not in ground truth | All IPs | Median query time |",
        "|---|---|---|---|---|---|---|",
    ]
    for tool, ips in found.items():
        hit = set(gt) & ips
        internal = {ip for ip in ips if is_internal(ip) and ip not in NOT_HOSTS}
        extra = internal - set(gt)
        t = times.get(f"01_{tool}", {}).get("median_s")
        lines.append(
            f"| {tool.capitalize()} | {len(hit)} / {len(gt)} | {len(hit) / len(gt):.0%} | {len(internal)} "
            f"| {len(extra)} | {len(ips)} | {f'{t:.2f} s' if t is not None else 'n/a'} |"
        )
    lines.append("")

    if len(found) == 2:
        a, b = found["splunk"], found["elastic"]
        if a == b:
            lines.append(f"Both tools return **the same {len(a)} IPs**.")
        else:
            lines.append(f"The tools disagree: {len(a - b)} IPs only in Splunk, {len(b - a)} only in Elastic.")
            for label, diff in (("Only in Splunk", a - b), ("Only in Elastic", b - a)):
                if diff:
                    lines.append(f"- {label}: {', '.join(sorted(diff, key=_ip_key)[:20])}")
        lines.append("")

    any_tool = set().union(*found.values())
    missed = [ip for ip in gt if ip not in any_tool]
    lines += ["**Ground-truth hosts not seen by either tool:** "
              + (", ".join(f"{ip} ({gt[ip]['hostname']})" for ip in missed) if missed else "none"), ""]

    extra = sorted({ip for ip in any_tool if is_internal(ip) and ip not in NOT_HOSTS} - set(gt), key=_ip_key)
    if extra:
        lines += ["**Internal IPs seen but not in the ground truth:** " + ", ".join(extra[:30])
                  + (" …" if len(extra) > 30 else ""), ""]
    return lines


def _ip_key(ip):
    try:
        return (0, ipaddress.ip_address(ip))
    except ValueError:
        return (1, ip)


def load_results(phase):
    out = {}
    for tool in TOOLS:
        path = RES / f"{phase}_{tool}.csv"
        if path.exists():
            out[tool] = load_csv(path)
    return out


def time_cell(times, key):
    t = times.get(key, {}).get("median_s")
    return f"{t:.2f} s" if t is not None else "n/a"


def score_phase_02(gt, times):
    lines = ["## Phase 2: Which subnets / zones?", ""]
    res = load_results("02")
    if not res:
        return lines + ["_No results yet: run `python3 analysis/run_queries.py 02`._", ""]
    expected = sorted({str(ipaddress.ip_network(ip + "/24", strict=False)) for ip in gt})
    lines += [f"Ground-truth /24 subnets: {', '.join(expected)}", "",
              "| Tool | Subnets found | Ground-truth subnets found | Hosts per subnet | Median query time |",
              "|---|---|---|---|---|"]
    for tool, rows in res.items():
        found = {r["subnet"] for r in rows}
        per = ", ".join(f"{r['subnet']} = {r['hosts']}" for r in rows[:6])
        lines.append(f"| {tool.capitalize()} | {len(found)} | {len(found & set(expected))} / {len(expected)} | {per} | {time_cell(times, '02_' + tool)} |")
    return lines + [""]


GT_SERVER_ROLES = {"dc_dns", "web_server", "server", "firewall"}


def role_matches(gt_role, predicted):
    if gt_role == "server":          # generic server in the ground truth: any server role counts
        return True
    if gt_role == "dc_dns":
        return predicted in ("dc_dns", "dns")
    return gt_role == predicted


def score_phase_03(gt, times):
    lines = ["## Phase 3: Which hosts are servers, and of what kind?", ""]
    res = load_results("03")
    if not res:
        return lines + ["_No results yet: run `python3 analysis/run_queries.py 03`._", ""]
    gt_servers = {ip: r["role"] for ip, r in gt.items() if r["role"] in GT_SERVER_ROLES}
    lines += ["| Tool | Servers found | Ground-truth servers detected | Correct role | Workstations flagged as servers | Not in ground truth | Median query time |",
              "|---|---|---|---|---|---|---|"]
    details = []
    for tool, rows in res.items():
        pred = {r["ip"]: r["role"] for r in rows}
        detected = [ip for ip in gt_servers if ip in pred]
        correct = [ip for ip in detected if role_matches(gt_servers[ip], pred[ip])]
        ws_fp = [ip for ip in pred if ip in gt and gt[ip]["role"] == "workstation"]
        unknown = [ip for ip in pred if ip not in gt]
        lines.append(f"| {tool.capitalize()} | {len(pred)} | {len(detected)} / {len(gt_servers)} | {len(correct)} / {len(detected)} "
                     f"| {len(ws_fp)} | {len(unknown)} | {time_cell(times, '03_' + tool)} |")
        details.append(f"- **{tool.capitalize()}**: " + "; ".join(
            f"{r['ip']} → {r['role']} (ports {r['ports']}, {r['clients']} clients)" for r in rows[:12]))
    lines += [""] + details + [""]
    missed = [f"{ip} ({gt[ip]['hostname']}, {role})" for ip, role in gt_servers.items()
              if not any(ip in {r["ip"] for r in rows} for rows in res.values())]
    if missed:
        lines += ["**Ground-truth servers not detected by either tool:** " + ", ".join(missed), ""]
    return lines


def edges(rows):
    return {(r["src"], r["dst"]): int(float(r["conns"])) for r in rows}


def score_phase_05(gt, times):
    lines = ["## Phase 5: Who talks to whom?", ""]
    res = load_results("05")
    if not res:
        return lines + ["_No results yet: run `python3 analysis/run_queries.py 05`._", ""]
    lines += ["| Tool | Edges (src → dst) | Internal ↔ internal | To external | Median query time |", "|---|---|---|---|---|"]
    sets = {}
    for tool, rows in res.items():
        e = edges(rows)
        sets[tool] = e
        internal = sum(1 for (_, d) in e if d not in ("external", "broadcast"))
        external = sum(1 for (_, d) in e if d == "external")
        lines.append(f"| {tool.capitalize()} | {len(e)} | {internal} | {external} | {time_cell(times, '05_' + tool)} |")
    lines.append("")
    if len(sets) == 2:
        a, b = sets["splunk"], sets["elastic"]
        same_keys = set(a) == set(b)
        same_counts = same_keys and all(a[k] == b[k] for k in a)
        lines.append("Both tools return **identical edges and connection counts**." if same_counts else
                     f"Edges only in Splunk: {len(set(a) - set(b))}, only in Elastic: {len(set(b) - set(a))}, "
                     f"same edge with different counts: {sum(1 for k in set(a) & set(b) if a[k] != b[k])}.")
        lines.append("")
    return lines


def agreement(phase, key_cols, value_col):
    """Do both tools return the same rows? Returns a one-line verdict or None."""
    res = load_results(phase)
    if len(res) != 2:
        return None
    def as_map(rows):
        return {tuple(r[k] for k in key_cols): int(float(r[value_col] or 0)) for r in rows}
    a, b = as_map(res["splunk"]), as_map(res["elastic"])
    if a == b:
        return f"Both tools return **identical rows** ({len(a)} {' × '.join(key_cols)} combinations, same `{value_col}`)."
    diff = sum(1 for k in set(a) | set(b) if a.get(k) != b.get(k))
    return f"The tools differ on {diff} of {len(set(a) | set(b))} rows."


def score_phase_04(gt, times):
    lines = ["## Phase 4: Which services run on the network?", ""]
    res = load_results("04")
    if not res:
        return lines + ["_No results yet: run `python3 analysis/run_queries.py 04`._", ""]
    rows = next(iter(res.values()))
    total = Counter()
    for r in rows:
        total[r["service"]] += int(float(r["conns"]))
    all_conns = sum(total.values())
    lines += ["| Service | Connections | Share |", "|---|---|---|"]
    lines += [f"| {svc} | {n:,} | {n / all_conns:.1%} |" for svc, n in total.most_common(10)]
    lines += ["", agreement("04", ["service", "proto"], "conns") or "",
              f"Median query time: Splunk {time_cell(times, '04_splunk')}, Elastic {time_cell(times, '04_elastic')}.", ""]
    return lines


def score_phase_06(gt, times):
    lines = ["## Phase 6: When is the network active?", ""]
    res = load_results("06")
    if not res:
        return lines + ["_No results yet: run `python3 analysis/run_queries.py 06`._", ""]
    rows = next(iter(res.values()))
    per_min = Counter()
    for r in rows:
        per_min[r["minute"]] += int(float(r["conns"]))
    busiest = max(per_min.items(), key=lambda kv: kv[1])
    quietest = min(per_min.items(), key=lambda kv: kv[1])
    lines += [f"{len(per_min)} minutes. Busiest minute {busiest[0]} UTC ({busiest[1]:,} connections), "
              f"quietest {quietest[0]} UTC ({quietest[1]:,}).", "",
              agreement("06", ["minute", "service"], "conns") or "",
              f"Median query time: Splunk {time_cell(times, '06_splunk')}, Elastic {time_cell(times, '06_elastic')}.", ""]
    return lines


# ---------------------------------------------------------------- Mermaid diagrams

def node_id(ip):
    return "n" + ip.replace(".", "_").replace(":", "_")


def mermaid_ground_truth(gt):
    out = ["```mermaid", "graph LR", '  internet(("Internet"))']
    zones = {}
    for ip, r in gt.items():
        zones.setdefault(r["zone"], []).append((ip, r))
    for zone, hosts in zones.items():
        out.append(f'  subgraph {zone}["{zone}"]')
        for ip, r in hosts:
            out.append(f'    {node_id(ip)}["{r["hostname"]}<br/>{ip}<br/>{r["role"]}"]')
        out.append("  end")
    fw = next((ip for ip, r in gt.items() if r["role"] == "firewall"), None)
    if fw:
        out.append(f"  {node_id(fw)} --- internet")
        for ip, r in gt.items():
            if ip != fw and r["role"] != "workstation":
                out.append(f"  {node_id(ip)} --- {node_id(fw)}")
        out.append(f"  internal_clients --- {node_id(fw)}")
    out.append("```")
    return out


def mermaid_tool(tool, gt, top=35):
    talk = load_results("05").get(tool)
    roles = {r["ip"]: r["role"] for r in load_results("03").get(tool, [])}
    if not talk:
        return [f"_No phase 5 results for {tool}._"]
    e = edges(talk)
    # one Internet node: sum every host's external traffic
    ext = Counter()
    internal = {}
    for (s, d), n in e.items():
        if d == "external":
            ext[s] += n
        elif d != "broadcast" and s not in NOT_HOSTS and d not in NOT_HOSTS:
            key = tuple(sorted((s, d)))
            internal[key] = internal.get(key, 0) + n
    keep = sorted(internal.items(), key=lambda kv: -kv[1])[:top]
    nodes = {ip for (a, b), _ in keep for ip in (a, b)} | set(roles)
    out = ["```mermaid", "graph LR", '  internet(("Internet"))']
    servers = sorted((ip for ip in nodes if ip in roles), key=_ip_key)
    clients = sorted((ip for ip in nodes if ip not in roles), key=_ip_key)
    for label, group in (("servers", servers), ("hosts", clients)):
        if group:
            out.append(f'  subgraph {tool}_{label}["{label}"]')
            for ip in group:
                name = gt[ip]["hostname"] + "<br/>" if ip in gt else ""
                role = "<br/>" + roles[ip] if ip in roles else ""
                out.append(f'    {node_id(ip)}["{name}{ip}{role}"]')
            out.append("  end")
    for (a, b), n in keep:
        out.append(f"  {node_id(a)} -- {n} --- {node_id(b)}")
    gw_total = sum(ext.values())
    if gw_total:
        out.append(f'  {tool}_hosts -- "{gw_total} conns" --- internet' if clients else f"  {node_id(servers[0])} --- internet")
    out.append("```")
    return out


def write_results_doc(score_lines, gt):
    doc = ["# Results", "",
           "_Generated by `analysis/compare.py` from the query outputs in `analysis/results/`._", ""]
    doc += score_lines[2:]  # drop the '# Scores' title
    doc += ["## Topology diagrams", "",
            "Node labels: hostname (only where the ground truth knows it) · IP · role found in phase 3. "
            f"Edges: the busiest internal ↔ internal pairs from phase 5 with their connection counts; "
            "all external traffic is collapsed into one Internet node.", "",
            "### Ground truth (CIC-IDS2017 victim network)", ""]
    doc += mermaid_ground_truth(gt) + [""]
    for tool in TOOLS:
        doc += [f"### Rebuilt by {tool.capitalize()}", ""] + mermaid_tool(tool, gt) + [""]
    path = ROOT / "docs" / "results.md"
    path.parent.mkdir(exist_ok=True)
    path.write_text("\n".join(doc) + "\n")
    return path


def main():
    gt = ground_truth()
    times = timings()
    lines = [
        "# Scores",
        "",
        f"Ground truth: {len(gt)} hosts from `analysis/ground_truth.csv`. "
        "Generated by `analysis/compare.py`; query times are medians of `RUNS` runs from `analysis/run_queries.py`.",
        "",
    ]
    for scorer in (score_phase_01, score_phase_02, score_phase_03, score_phase_04, score_phase_05, score_phase_06):
        lines += scorer(gt, times)
    report = "\n".join(lines)
    RES.mkdir(parents=True, exist_ok=True)
    (RES / "scores.md").write_text(report + "\n")
    doc = write_results_doc(lines, gt)
    print(report)
    print(f"[+] {doc.relative_to(ROOT)} written (scores + Mermaid diagrams)")


if __name__ == "__main__":
    main()
