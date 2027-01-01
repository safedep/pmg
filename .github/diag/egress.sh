#!/usr/bin/env bash
# Deep diagnostics on a runner whose resolv.conf points at a local egress
# resolver. PHASE is before, pmg or exempt.
set -uo pipefail
phase="$1"
out="${RUNNER_TEMP}/diag/${phase}"
mkdir -p "$out"
run() { local name="$1"; shift; { echo "\$ $*"; timeout 30 "$@"; echo "rc=$?"; } > "${out}/${name}.txt" 2>&1; }

run resolv cat /etc/resolv.conf
run hosts cat /etc/hosts
run listen sudo ss -ltnup
run nft sudo nft list ruleset
run iptables sudo iptables-save
for h in api.github.com github.com codeload.github.com objects.githubusercontent.com uploads.github.com pipelines.actions.githubusercontent.com proxy.golang.org registry.npmjs.org; do
  echo "$h default=$(dig +time=3 +tries=1 +short A "$h" | tr '\n' ' ') egress=$(dig +time=3 +tries=1 +short A @127.0.0.100 "$h" | tr '\n' ' ') azure=$(dig +time=3 +tries=1 +short A @168.63.129.16 "$h" | tr '\n' ' ')"
done > "${out}/dns.txt" 2>&1

# The process that holds 127.0.0.2:443 and the resolver port.
for pid in $(sudo ss -ltnpH | grep -E '(127\.0\.0\.[0-9]+|0\.0\.0\.0|\*|\[::\]):(443|53|80) ' | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
  {
    echo "pid=$pid exe=$(sudo readlink "/proc/$pid/exe") user=$(ps -o user= -p "$pid")"
    echo "cmd=$(sudo cat "/proc/$pid/cmdline" | tr '\0' ' ')"
    echo "cgroup=$(sudo cat "/proc/$pid/cgroup")"
    timeout 10 systemctl status "$pid" --no-pager 2>&1 | head -12
  } >> "${out}/holders.txt"
done
if command -v repoint-resolv-conf >/dev/null 2>&1; then run repoint-script sudo cat "$(command -v repoint-resolv-conf)"; fi
timeout 60 sudo grep -rls "repoint-resolv-conf" /etc /usr/local/bin /usr/local/sbin /usr/sbin /usr/lib/systemd/system /run/systemd 2>/dev/null | head -10 > "${out}/repoint-files.txt"

# Requests, with a snapshot of the sockets while one is in flight.
for _ in 1 2 3; do
  curl -sS -o /dev/null -m 20 -w "curl %{http_code} %{remote_ip}:%{remote_port}\n" https://api.github.com/rate_limit >> "${out}/requests.txt" 2>&1 || echo "curl rc=$?" >> "${out}/requests.txt"
  python3 -I "$(dirname "$0")/rawhello.py" api.github.com >> "${out}/requests.txt" 2>&1
  timeout 30 gh api rate_limit --jq .rate.remaining >> "${out}/requests.txt" 2>&1 || echo "gh failed" >> "${out}/requests.txt"
done
( curl -sS -o /dev/null -m 20 --limit-rate 1k https://api.github.com/ >/dev/null 2>&1 & sleep 0.5; sudo ss -tnpi 2>&1 | tee "${out}/sockets-inflight.txt" >/dev/null; wait ) || true
cat "${out}/requests.txt"
