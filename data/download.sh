#!/usr/bin/env bash
# Prepare a 1-hour slice of CIC-IDS2017 Monday (benign-only) traffic.
#
# 1. Get the PCAP link from https://www.unb.ca/cic/datasets/ids-2017.html (form → download page)
#    and download Monday-WorkingHours.pcap (~10 GB) into data/raw/.
#    Or:  ./data/download.sh --url "<direct link to Monday-WorkingHours.pcap>"
# 2. This script cuts OFFSET_MIN..OFFSET_MIN+DURATION_MIN minutes after the first packet
#    into data/pcap/monday_1h.pcap (needs editcap + tshark: sudo apt install tshark).
#
# Env overrides: OFFSET_MIN (default 60), DURATION_MIN (default 60)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RAW="$ROOT/data/raw/Monday-WorkingHours.pcap"
OUT="$ROOT/data/pcap/monday_1h.pcap"
OFFSET_MIN="${OFFSET_MIN:-60}"
DURATION_MIN="${DURATION_MIN:-60}"

mkdir -p "$ROOT/data/raw" "$ROOT/data/pcap"

if [[ "${1:-}" == "--url" && -n "${2:-}" ]]; then
  echo "[*] Downloading to $RAW (resumable, ~10 GB)…"
  curl -L --fail -C - -o "$RAW" "$2"
fi

if [[ ! -s "$RAW" ]]; then
  echo "[!] $RAW not found."
  echo "    Download Monday-WorkingHours.pcap from the CIC-IDS2017 page and put it there,"
  echo "    or run: $0 --url '<direct link>'"
  exit 1
fi

for tool in editcap tshark; do
  command -v "$tool" >/dev/null || { echo "[!] $tool missing: sudo apt install tshark"; exit 1; }
done

# First packet timestamp (reads only one packet → fast even on 10 GB)
first_epoch=$(tshark -r "$RAW" -c 1 -T fields -e frame.time_epoch | cut -d. -f1)
start=$(( first_epoch + OFFSET_MIN * 60 ))
end=$(( start + DURATION_MIN * 60 ))
fmt() { TZ=UTC date -d "@$1" '+%Y-%m-%d %H:%M:%S'; }

echo "[*] First packet : $(fmt "$first_epoch") UTC"
echo "[*] Slice        : $(fmt "$start") → $(fmt "$end") UTC"

# TZ=UTC so editcap reads the -A/-B times as UTC on every Wireshark version
TZ=UTC editcap -A "$(fmt "$start")" -B "$(fmt "$end")" "$RAW" "$OUT"

echo "[+] Wrote $OUT ($(du -h "$OUT" | cut -f1))"
command -v capinfos >/dev/null && capinfos -c -u -a -e "$OUT" || true
echo "[i] Splunk Free = 500 MB/day of indexed data. If the Zeek logs exceed ~450 MB, use DURATION_MIN=30."
