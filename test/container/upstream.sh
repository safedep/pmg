#!/bin/bash
# upstream.sh checks PMG_UPSTREAM_PROXY and PMG_UPSTREAM_NO_PROXY of
# pmg-entrypoint.sh. The runner has Squid on port 3128, and the parent of
# Squid is a tinyproxy on port 8888 in a second container. The runner is on
# an internal network, so the tinyproxy container is its only route to the
# registry. An install that succeeds went through that container.
#
# Usage: test/container/upstream.sh <pmg-image>
# The PMG image is a build of the Dockerfile at the root of the repository.
# shellcheck disable=SC2016 # the shells in the containers expand these
set -euo pipefail

PMG_IMAGE=${1:?usage: $0 <pmg-image>}
# shellcheck source-path=SCRIPTDIR
. "$(dirname "$0")/lib.sh"

net=pmg-upstream-net
proxy=pmg-upstream-proxy
web=pmg-upstream-web
upstream=http://$proxy:8888
squid=http://127.0.0.1:3128

cleanup() {
  if [ "$fails" -gt 0 ]; then
    echo "----- docker logs $proxy"
    docker logs "$proxy" 2>&1 | tail -n 50 || true
  fi
  docker rm -f -v "$proxy" "$web" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}

# refused checks that the entrypoint stops with exit code 1 and the message,
# and that the output does not hold the password of the value.
refused() {
  local out rc=0
  out=$(docker run --rm -e PMG_UPSTREAM_PROXY="$1" "$RUNNER_IMAGE" 2>&1) || rc=$?
  echo "$out"
  [ "$rc" -eq 1 ] && grep -q "$2" <<<"$out" && ! grep -q hunter2 <<<"$out"
}

daemon_pid() { in_runner sed -n 's/.*"pid"[^0-9]*\([0-9]*\).*/\1/p' /run/pmg/proxy-state.json; }

# has_env checks that the environment of a process holds each line.
has_env() {
  local pid=$1 env line
  shift
  env=$(in_runner sh -c 'tr "\0" "\n" <"/proc/$0/environ"' "$pid")
  echo "$env"
  for line in "$@"; do grep -qx "$line" <<<"$env" || return 1; done
}

# job runs a command as a job step of the runner. The new npm cache makes
# npm get every file from the registry.
job() { in_runner bash -c '. /run/pmg/env && cd "$(mktemp -d)" && "$@"' job "$@"; }
npm_install() { job npm install --cache .cache --no-audit --no-fund "$1"; }

blocked() {
  local out
  if out=$(npm_install "$1" 2>&1); then
    echo "$out"
    return 1
  fi
  echo "$out"
  grep -q E403 <<<"$out"
}

in_proxy_log() {
  local log
  log=$(docker logs "$proxy" 2>&1)
  grep -q "$1" <<<"$log"
}

direct() {
  [ "$(in_runner curl -fsS -x "$squid" http://direct.test/)" = web-ok ] || return 1
  [ "$(in_runner curl -fsS -x "$squid" http://proxied.test/)" = web-ok ] || return 1
  in_proxy_log proxied.test && ! in_proxy_log direct.test
}

restarted() {
  local pid
  for _ in $(seq 30); do
    pid=$(daemon_pid)
    if [ -n "$pid" ] && [ "$pid" != "$1" ] && has_env "$pid" "HTTPS_PROXY=$upstream"; then return; fi
    sleep 1
  done
  return 1
}

build_runner_image
RUNNER_IMAGE=pmg-upstream-runner:test
docker build -q -t "$RUNNER_IMAGE" - >/dev/null <<EOF
FROM pmg-trust-runner:test
RUN apk add --no-cache curl nodejs npm squid tinyproxy
COPY <<CONF /etc/squid/squid.conf
http_port 3128
http_access allow all
cache deny all
cache_peer $proxy parent 8888 0 no-query no-digest default
never_direct allow all
CONF
COPY <<CONF /etc/tinyproxy/tinyproxy.conf
Port 8888
LogLevel Info
CONF
COPY --chmod=0755 <<'SH' /usr/local/bin/squid-dockerd
#!/bin/sh
squid
exec dockerd-entrypoint.sh "\$@"
SH
ENTRYPOINT ["/opt/safedep/pmg/bin/pmg-entrypoint.sh", "squid-dockerd"]
EOF

for value in "$proxy:8888" "http://$proxy" "https://user:hunter2@$proxy:8888" "socks5://$proxy:8888"; do
  check "the value $value stops the start" refused "$value" "must have the form http://host:port"
done
check "a loopback address stops the start" refused "http://user:hunter2@127.0.0.1:3128" "names a proxy in this container"
check "localhost stops the start" refused "http://LOCALHOST:3128" "names a proxy in this container"

docker network create --internal "$net" >/dev/null
docker run -d --name "$proxy" --network "$net" --entrypoint tinyproxy "$RUNNER_IMAGE" -d >/dev/null
docker network connect bridge "$proxy"
docker run -d --name "$web" --network "$net" --network-alias direct.test --network-alias proxied.test \
  --entrypoint node "$RUNNER_IMAGE" -e 'require("http").createServer((q, s) => s.end("web-ok")).listen(80)' >/dev/null
check "the internal network has no route to the registry" \
  docker run --rm --network "$net" --entrypoint sh "$RUNNER_IMAGE" -c '! curl -sS -m 10 -o /dev/null https://registry.npmjs.org/'

start_runner pmg-upstream-on --network "$net" -e PMG_CONTAINER_TRUST=1 -e PMG_SUPERVISE_INTERVAL=1 \
  -e PMG_PROXY_SERVER_ENFORCE_PORTS=80,443,8888 \
  -e PMG_UPSTREAM_PROXY="$upstream" -e PMG_UPSTREAM_NO_PROXY=direct.test \
  -e HTTPS_PROXY="$squid" -e HTTP_PROXY="$squid" -e NO_PROXY=job.test
old_pid=$(daemon_pid)
check "the PMG daemon gets the upstream proxy" has_env "$old_pid" "HTTPS_PROXY=$upstream" "HTTP_PROXY=$upstream" NO_PROXY=direct.test
check "the wrapped command keeps its proxy variables" has_env "$(in_runner pidof dockerd)" "HTTPS_PROXY=$squid" "HTTP_PROXY=$squid" NO_PROXY=job.test
check "npm install of an allowed package succeeds" npm_install is-number@7.0.0
check "npm install of a malicious package is blocked" blocked safedep-test-pkg@0.1.3
check "the upstream proxy gets the registry requests of PMG" in_proxy_log "CONNECT registry.npmjs.org:443"
check "PMG connects directly to a host of PMG_UPSTREAM_NO_PROXY" direct

in_runner kill -9 "$old_pid"
check "the supervisor starts PMG again with the upstream proxy" restarted "$old_pid"
check "npm install of a malicious package is blocked after the restart" blocked safedep-test-pkg@0.1.3
stop_runner

finish
