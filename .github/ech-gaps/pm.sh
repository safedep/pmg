#!/usr/bin/env bash
# Check A: capture the ClientHellos of one client at a time, without PMG,
# and print one PMHELLO line per client. Source it, then call cap.
W="$RUNNER_TEMP/pm"
mkdir -p "$W"
PCAP=/var/tmp/pmcap
sudo install -d -m 0755 -o root -g root "$PCAP"

summarize() { # name version rc pcap
  local name=$1 ver=$2 rc=$3 f=$4
  sudo chmod a+r "$f"
  local pkts
  pkts=$(capinfos -c -M "$f" 2>&1 | awk -F': *' '/Number of packets/ {print $2}')
  tshark -r "$f" -Y 'tls.handshake.type == 1' -T fields \
    -e tls.handshake.extensions_server_name -e tls.handshake.extension.type -E separator='|' \
    2> "$W/$name.tshark.err" > "$W/$name.hellos"
  echo "  $name capture: file $(stat -c %s "$f" 2>&1) bytes, packets ${pkts:-?}, dumpcap: $(tr '\n' ' ' < "$W/$name.dumpcap.err" | cut -c1-200), tshark: $(head -2 "$W/$name.tshark.err" | tr '\n' ' ' | cut -c1-200)"
  awk -F'|' -v n="$name" -v v="$ver" -v rc="$rc" '
    { t++; e = ("," $2 ",") ~ /,(65037|0xfe0d),/; if (e) ech++; tot[$1]++; if (e) ek[$1]++ }
    END {
      printf "PMHELLO %s | version %s | exit %d | hellos %d | with 0xfe0d %d |", n, v, rc, t + 0, ech + 0
      for (k in tot) printf " %s=%d/%d", (k == "" ? "(no SNI)" : k), ek[k] + 0, tot[k]
      print ""
    }' "$W/$name.hellos"
}

cap() { # name version command...
  local name=$1 ver=$2
  shift 2
  local d="$W/run-$name" f="$PCAP/$name.pcapng"
  rm -rf "$d" && mkdir -p "$d"
  sudo dumpcap -q -i any -f 'tcp port 443 or udp port 443' -w "$f" > "$W/$name.dumpcap.err" 2>&1 &
  local pid=$!
  sleep 4
  (cd "$d" && D="$d" "$@") > "$W/$name.out" 2>&1
  local rc=$?
  sleep 2
  sudo pkill -INT -x dumpcap
  timeout 15 tail --pid="$pid" -f /dev/null || sudo pkill -KILL -x dumpcap
  wait "$pid"
  summarize "$name" "$ver" "$rc" "$f" | tee -a "$W/pm-results.txt"
  if [ "$rc" != 0 ]; then tail -5 "$W/$name.out" | sed "s/^/  $name: /"; fi
}
