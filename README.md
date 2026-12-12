# Network Topology Discovery: Splunk vs Elastic

> Same Zeek logs, same questions, two SIEMs. How accurately does each one rebuild a network's
> topology from passive traffic, compared with the known ground truth?

**Status:** 🚧 work in progress. Day 1 done: identical Zeek data in both tools (phase 0 counts match).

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

# 2. Elasticsearch needs this kernel setting
#    WSL2 (Ubuntu shell):  sudo sysctl -w vm.max_map_count=262144
#    Make it permanent on Windows: %UserProfile%\.wslconfig
#      [wsl2]
#      kernelCommandLine = "sysctl.vm.max_map_count=262144"
#    Linux: sudo sysctl -w vm.max_map_count=262144

# 3. Stack
docker compose up -d
#    Splunk  → http://localhost:8000  (admin / SPLUNK_PASSWORD)
#    Kibana  → http://localhost:5601  (elastic / ELASTIC_PASSWORD)

# 4. Data
./data/download.sh            # needs data/raw/Monday-WorkingHours.pcap
./zeek/process_pcaps.sh       # → zeek/logs/*.log + expected_counts.csv

# 5a. Splunk ingestion: TA for Zeek (Splunkbase app 5466, download it manually)
#     + the ntd_zeek app from this repo (index=zeek, monitor /data/zeek, 2017 timestamps)
mkdir -p /tmp/ta && tar xzf ~/Downloads/ta-for-zeek_*.tgz -C /tmp/ta
docker cp /tmp/ta/Splunk_TA_zeek ntd-splunk:/opt/splunk/etc/apps/
docker cp splunk/config/ntd_zeek ntd-splunk:/opt/splunk/etc/apps/
docker exec -u root ntd-splunk chown -R splunk:splunk \
  /opt/splunk/etc/apps/Splunk_TA_zeek /opt/splunk/etc/apps/ntd_zeek
docker restart ntd-splunk

# 5b. Elastic ingestion: Zeek integration assets + standalone Elastic Agent
#     (install the integration once: Kibana → Integrations → Zeek → Install assets,
#      or POST /api/fleet/epm/packages/zeek)
sudo chown root:root elastic/agent/elastic-agent.yml   # the agent refuses configs owned by other users
docker compose -f docker-compose.yml -f elastic/agent/compose.agent.yml up -d elastic-agent

# 6. Run every phase in both tools and score against the ground truth
python3 analysis/run_queries.py      # → analysis/results/<phase>_<tool>.csv + timings.json
python3 analysis/compare.py          # → analysis/results/scores.md
```

Check that phase 0 returns the same counts in both tools as `zeek/logs/expected_counts.csv`.

### Gotchas we hit (so you don't)

- **Ports 8000/8089 already taken on Windows** → a local Splunk install (`splunkd`) is running.
  Stop it (`Stop-Service Splunkd` as admin) or change the host ports in `docker-compose.yml`.
- **Splunk Free refuses REST logins from outside the container** (HTTP 401, "Remote login disabled").
  `splunk/config/ntd_zeek/default/server.conf` sets `allowRemoteLogin = always`; fine because
  port 8089 is published on 127.0.0.1 only.
- **2017 data in Splunk**: by default Splunk rejects timestamps older than 2000 days and freezes
  data older than 6 years. `splunk/config/ntd_zeek` sets `MAX_DAYS_AGO` and `frozenTimePeriodInSecs`.
- **ES|QL returns 1000 rows by default**; `run_queries.py` adds `LIMIT 10000` so both tools return
  complete result sets. Splunk queries run over *All time* (`earliest_time=0`).
- **`zeek/logs` must not be deleted and recreated** while the containers run: they bind-mount
  the directory, so `process_pcaps.sh` empties it in place.

## Repository layout

```
docker-compose.yml     Splunk + Elasticsearch + Kibana (localhost only)
data/download.sh       1-hour slice of CIC-IDS2017 Monday with editcap
zeek/                  Zeek runner + site config (JSON, local nets)
splunk/searches/       00_…08_ .spl
splunk/config/ntd_zeek Splunk app: index=zeek, monitor input, props for 2017 data
elastic/esql/          00_…08_ .esql  (same numbering)
elastic/agent/         standalone Elastic Agent policy (Zeek integration) + compose file
analysis/              ground_truth.csv, run_queries.py (SPL + ES|QL, timings), compare.py (scores)
docs/                  methodology, results, images
```

## Dataset & credits

CIC-IDS2017, Canadian Institute for Cybersecurity, University of New Brunswick
(Sharafaldin, Lashkari & Ghorbani, ICISSP 2018). Ground truth is taken from the
victim-network host list published on the dataset page. No PCAPs or logs are stored in this repo.
