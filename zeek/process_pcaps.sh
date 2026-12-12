#!/usr/bin/env bash
# Run Zeek (Docker) over data/pcap/*.pcap → JSON logs in zeek/logs/
# Keeps conn, dns, dhcp, http, ssl (the logs the queries use) and reports sizes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PCAP_DIR="$ROOT/data/pcap"
LOG_DIR="$ROOT/zeek/logs"
IMAGE="${ZEEK_IMAGE:-zeek/zeek:lts}"
KEEP=(conn dns dhcp http ssl)

shopt -s nullglob
pcaps=("$PCAP_DIR"/*.pcap)
(( ${#pcaps[@]} )) || { echo "[!] No .pcap in $PCAP_DIR — run data/download.sh first"; exit 1; }

mkdir -p "$LOG_DIR" && find "$LOG_DIR" -mindepth 1 -delete

for pcap in "${pcaps[@]}"; do
  name="$(basename "$pcap")"
  echo "[*] Zeek → $name"
  docker run --rm \
    -v "$PCAP_DIR:/pcap:ro" \
    -v "$ROOT/zeek:/zeek-cfg:ro" \
    -v "$LOG_DIR:/logs" \
    -w /logs \
    "$IMAGE" \
    zeek -C -r "/pcap/$name" /zeek-cfg/site.zeek
done

# Drop logs we don't use (weird, files, x509, …) to save Splunk license volume
for f in "$LOG_DIR"/*.log; do
  base="$(basename "$f" .log)"
  [[ " ${KEEP[*]} " == *" $base "* ]] || rm -f "$f"
done

echo
echo "[+] Zeek logs (events / size):"
total=0
for f in "$LOG_DIR"/*.log; do
  n=$(wc -l < "$f"); s=$(stat -c %s "$f"); total=$(( total + s ))
  printf "    %-10s %10d events  %8s\n" "$(basename "$f")" "$n" "$(numfmt --to=iec "$s")"
done
echo "    total size: $(numfmt --to=iec "$total")"
(( total > 450*1024*1024 )) && echo "[!] > 450 MB: over the Splunk Free daily limit — use a shorter slice." || true

# Save counts: the Day-1 milestone is "same counts in Splunk and Elastic"
for f in "$LOG_DIR"/*.log; do echo "$(basename "$f" .log),$(wc -l < "$f")"; done \
  > "$LOG_DIR/expected_counts.csv"
echo "[+] Expected counts → zeek/logs/expected_counts.csv"
