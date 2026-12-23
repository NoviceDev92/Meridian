#!/usr/bin/env bash
# Regenerates the sample captures in samples/ from the real lab (Linux/WSL):
#   samples/bootp-dns-demo.pcap   normal BOOTP -> DNS bootstrap traffic
#   samples/attack-demo.pcap      the same, plus every tools/attack_lab.py scenario
# Then prints what Mini-Wireshark's analysis flags in each.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -x build/sniffer_cli ]] || ./build.sh build
mkdir -p samples
B=build
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT

start_lab() {
    $B/dns_server --port 9153 --zones config/upstream_zones.conf --server-ip 8.8.8.8 >/dev/null & PIDS+=($!)
    $B/dns_server --port 9053 --zones config/local_zones.conf --upstream 127.0.0.1 --upstream-port 9153 >/dev/null & PIDS+=($!)
    $B/bootp_server --port 9067 --dns 192.168.10.2 >/dev/null & PIDS+=($!)
    sleep 0.5
}

capture() {  # out_file command...
    local out="$1"; shift
    $B/sniffer_cli --out "$out" >/dev/null & local snif=$!
    sleep 0.5
    "$@"
    sleep 0.5
    kill -INT "$snif"; wait "$snif" || true
}

normal_traffic() { $B/node_client >/dev/null; }
attack_traffic() { normal_traffic; python3 tools/attack_lab.py all; }

start_lab
capture samples/bootp-dns-demo.pcap normal_traffic
capture samples/attack-demo.pcap attack_traffic

for f in samples/bootp-dns-demo.pcap samples/attack-demo.pcap; do
    echo; echo "=================== $f"
    $B/sniffer_cli --read "$f" --filter security --stats | sed -n '1,200p'
done
