# Helpers for checks C, D and E. Source it. The checks record results and
# never stop the step.
set +e +o pipefail
STATE=/run/pmg-gaps/state.json
NPM_URL=https://registry.npmjs.org/is-number
TRACE_URL=https://crypto.cloudflare.com/cdn-cgi/trace
ECHC="$RUNNER_TEMP/echclient"
sudo mkdir -p /run/pmg-gaps

ech_key() { dig +short HTTPS crypto.cloudflare.com | grep -o 'ech=[^ ]*' | head -1 | cut -d= -f2-; }

ech_pair() { # label
  local key
  key=$(ech_key)
  echo "[$1] ECHConfigList from crypto.cloudflare.com: ${key:0:24}... (${#key} chars)"
  "$ECHC" "$1-npm" "$NPM_URL" "$key"
  "$ECHC" "$1-trace" "$TRACE_URL" "$key"
}

curl_check() { # label url
  local v
  v=$(curl -sS -v -m 20 -o /dev/null -w 'HTTP %{http_code}\n' "$2" 2>&1)
  echo "CURL $1 url=$2 $(grep -E '^HTTP [0-9]+|^curl: \(' <<<"$v" | tr '\n' ' ') $(grep -m1 -i 'issuer:' <<<"$v" | sed 's/^\* *//')"
}

start() { # phase binary [flags...]
  local phase=$1 bin=$2
  shift 2
  sudo "$bin" --debug --log "/run/pmg-gaps/$phase-app.log" proxy start --daemon --enforce \
    --port 7777 --state "$STATE" --log-file "/run/pmg-gaps/$phase-proxy.log" "$@"
  echo "[$phase] start exit $?"
  sudo "$bin" proxy status --state "$STATE" 2>&1 | grep -i -E 'version|policy|kernel|profile' | sed "s/^/[$phase status] /"
}

stop() { # phase binary
  sudo "$2" proxy stop --state "$STATE" 2>&1 | sed "s/^/[$1 stop] /"
  summary "$1"
}

summary() { # phase
  local L="$RUNNER_TEMP/$1-daemon.log" n
  sudo cat "/run/pmg-gaps/$1-app.log" "/run/pmg-gaps/$1-proxy.log" > "$L" 2>/dev/null
  echo "[$1 log] lines with 'no server name to decide on': $(grep -c 'no server name to decide on' "$L")"
  grep 'no server name to decide on' "$L" | cut -c1-320 | head -4 | sed "s/^/[$1 log] /"
  for n in registry.npmjs.org pypi.org files.pythonhosted.org crypto.cloudflare.com cloudflare-ech.com; do
    echo "[$1 log $n] server name $(grep -c -F "server name \\\"$n\\\"" "$L") | will handle $(grep -c -F "will handle $n:" "$L") | tunneling $(grep -c -F "Tunneling $n:" "$L") | splicing $(grep -c -E "splicing .* to $n:" "$L") | CONNECT-or-other lines $(grep -c -F "$n" "$L")"
    grep -F -e "server name \\\"$n\\\"" -e "will handle $n:" -e "Tunneling $n:" "$L" | cut -c1-320 | head -3 | sed "s/^/[$1 log $n] /"
    grep -E "splicing .* to $n:" "$L" | cut -c1-320 | head -2 | sed "s/^/[$1 log $n] /"
  done
  grep -E 'network policy (would )?den' "$L" | cut -c1-320 | head -8 | sed "s/^/[$1 log policy] /"
}
