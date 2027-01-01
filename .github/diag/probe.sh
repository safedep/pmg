#!/usr/bin/env bash
# Probes api.github.com and two control hosts with several TLS clients for
# DURATION seconds and writes one line for each result.
set -uo pipefail
variant="$1"
duration="${2:-720}"
interval="${3:-10}"
out="${RUNNER_TEMP}/diag"
mkdir -p "$out"
log="${out}/probe.log"
here="$(cd "$(dirname "$0")" && pwd)"

note() { printf '%s %s\n' "$(date -u +%H:%M:%S.%3N)" "$*" | tee -a "$log"; }

dns() {
  note "DNS getent $(getent ahosts api.github.com | awk '{print $1}' | sort -u | tr '\n' ' ')"
  if command -v dig >/dev/null 2>&1; then
    note "DNS dig A $(dig +short A api.github.com | tr '\n' ' ') AAAA $(dig +short AAAA api.github.com | tr '\n' ' ')"
  fi
}

probe() {
  local name="$1"
  shift
  local o rc
  o="$("$@" 2>&1)"
  rc=$?
  o="$(printf '%s' "$o" | tr '\n' ' ' | cut -c1-400)"
  if [ "$rc" -eq 0 ]; then
    note "PROBE ${variant} ${name} ok ${o}"
  else
    note "PROBE ${variant} ${name} FAIL rc=${rc} ${o}"
  fi
}

node_fetch="fetch('https://api.github.com/rate_limit').then(r=>console.log(r.status)).catch(e=>{console.log(String(e.cause?.code||''),String(e.cause?.message||e.message));process.exit(1)})"

end=$(( $(date +%s) + duration ))
i=0
while [ "$(date +%s)" -lt "$end" ]; do
  i=$((i + 1))
  if [ $((i % 6)) -eq 1 ]; then dns; fi
  probe curl-api curl -sS -o /dev/null -m 20 -w '%{http_code} %{remote_ip}:%{remote_port}' https://api.github.com/rate_limit
  probe node-api node -e "$node_fetch"
  probe gh-api gh api rate_limit --jq .rate.remaining
  probe raw-api python3 -I "${here}/rawhello.py" api.github.com
  probe curl-github curl -sS -o /dev/null -m 20 -w '%{http_code} %{remote_ip}' https://github.com/
  probe curl-goproxy curl -sS -o /dev/null -m 20 -w '%{http_code} %{remote_ip}' https://proxy.golang.org/
  sleep "$interval"
done

api_fail="$(grep -c -E "PROBE ${variant} (curl|node|gh|raw)-api FAIL" "$log" || true)"
ctl_fail="$(grep -c -E "PROBE ${variant} curl-(github|goproxy) FAIL" "$log" || true)"
note "SUMMARY variant=${variant} iterations=${i} api_fail=${api_fail} control_fail=${ctl_fail}"
if [ "$api_fail" -gt 0 ]; then
  echo "::error::${api_fail} api.github.com probes failed under ${variant}"
  exit 1
fi
