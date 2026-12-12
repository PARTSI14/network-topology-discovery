# Network Topology Discovery: Splunk vs Elastic

> Same Zeek logs, same questions, two SIEMs. How accurately does each one rebuild a network's
> topology from passive traffic, compared with the known ground truth?

**Status:** 🚧 work in progress (Day 1: infrastructure & data)

## What this project does

1. Takes 1 hour of benign traffic from the public **CIC-IDS2017** dataset (Monday).
2. Runs **Zeek** over the PCAP → `conn`, `dns`, `dhcp`, `http`, `ssl` logs in JSON.
3. Loads the *identical* logs into **Splunk** (Add-on for Zeek, CIM) and **Elastic** (Zeek integration, ECS).
4. Answers the same topology questions in **SPL** and **ES|QL**, one file per phase.
5. Scores each tool against the dataset's published network diagram (host recall, server-role accuracy, query speed).

## Phases

| # | Question | Splunk | Elastic |
|---|----------|--------|---------|
| 0 | What data do I have? | [00](splunk/searches/00_data_inventory.spl) | [00](elastic/esql/00_data_inventory.esql) |
| 1 | Which hosts exist? | [01](splunk/searches/01_host_discovery.spl) | [01](elastic/esql/01_host_discovery.esql) |
| 2 | Which subnets / zones? | _todo_ | _todo_ |
| 3 | Which hosts are servers, and of what kind? | _todo_ | _todo_ |
| 5 | Who talks to whom? | _todo_ | _todo_ |
| 8 | Asset inventory (IP, role, zone) | _todo_ | _todo_ |

## Results

_Coming on Day 2: host recall, role accuracy, query timings and three topology diagrams
(ground truth · Splunk · Elastic)._

## Reproduce it

Requirements: Docker Desktop with ≥ 8 GB RAM (WSL2 backend on Windows), ≥ 40 GB free disk,
`tshark`/`editcap` (`sudo apt install tshark` in WSL/Linux).

```bash
# 1. Secrets
cp .env.example .env          # then edit every value

# 2. Elasticsearch needs this kernel setting (Windows/WSL2, run in PowerShell):
#    wsl -d docker-desktop -u root sysctl -w vm.max_map_count=262144
#    Linux: sudo sysctl -w vm.max_map_count=262144

# 3. Stack
docker compose up -d
#    Splunk  → http://localhost:8000  (admin / SPLUNK_PASSWORD)
#    Kibana  → http://localhost:5601  (elastic / ELASTIC_PASSWORD)

# 4. Data
./data/download.sh            # needs data/raw/Monday-WorkingHours.pcap
./zeek/process_pcaps.sh       # → zeek/logs/*.log + expected_counts.csv
```

## Repository layout

```
docker-compose.yml     Splunk + Elasticsearch + Kibana (localhost only)
data/download.sh       1-hour slice of CIC-IDS2017 Monday with editcap
zeek/                  Zeek runner + site config (JSON, local nets)
splunk/searches/       00_…08_ .spl
elastic/esql/          00_…08_ .esql  (same numbering)
analysis/              ground_truth.csv, export + comparison + diagrams (Python)
docs/                  methodology, results, images
```

## Dataset & credits

CIC-IDS2017, Canadian Institute for Cybersecurity, University of New Brunswick
(Sharafaldin, Lashkari & Ghorbani, ICISSP 2018). Ground truth is taken from the
victim-network host list published on the dataset page. No PCAPs or logs are stored in this repo.
