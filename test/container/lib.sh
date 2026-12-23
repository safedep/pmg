#!/bin/bash
# lib.sh holds the helpers that the scripts in this directory share. A script
# sets PMG_IMAGE and then sources this file.

RUNNER_IMAGE=pmg-trust-runner:test
runner=""
fails=0
runner_fails=0

check() {
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then
    echo "PASS: $name"
  else
    echo "FAIL: $name"
    tail -n 20 <<<"$out"
    fails=$((fails + 1))
  fi
}

dump() {
  echo "----- docker logs $runner"
  docker logs "$runner" 2>&1 | tail -n 100 || true
  echo "----- /var/log/pmg-runc.log"
  docker exec "$runner" cat /var/log/pmg-runc.log 2>&1 || true
}

stop_runner() {
  if [ -n "$runner" ]; then
    if [ "$fails" -gt "$runner_fails" ]; then dump; fi
    docker rm -f -v "$runner" >/dev/null 2>&1 || true
    runner=""
  fi
}

# on_exit calls cleanup when the script defines it.
on_exit() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then fails=$((fails + 1)); fi
  stop_runner
  if declare -F cleanup >/dev/null; then cleanup; fi
  exit "$rc"
}
trap on_exit EXIT

# start_runner starts the runner and waits for its dockerd. dockerd starts
# after pmg-entrypoint.sh has started PMG. RUNNER_IMAGE names the image.
start_runner() {
  runner=$1
  runner_fails=$fails
  shift
  docker run -d --privileged --name "$runner" "$@" "$RUNNER_IMAGE" >/dev/null
  for _ in $(seq 90); do
    if docker exec "$runner" docker info >/dev/null 2>&1; then return; fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$runner")" != true ]; then break; fi
    sleep 1
  done
  echo "FAIL: dockerd in $runner did not start"
  return 1
}

in_runner() { docker exec -i "$runner" "$@"; }

build_runner_image() {
  docker build -q -t "$RUNNER_IMAGE" --build-arg PMG_IMAGE="$PMG_IMAGE" - >/dev/null <<'EOF'
ARG PMG_IMAGE
FROM ${PMG_IMAGE} AS pmg
FROM docker:29.10.1-dind@sha256:fbbc96e0af32cdc190aff92ba97a1281a115351a723afe21af78879cc55126b0
# Original: docker:29.10.1-dind
# BusyBox stat does not name cgroup2fs. pmg-entrypoint.sh needs the stat of coreutils.
RUN apk add --no-cache bash coreutils
COPY --from=pmg /opt/safedep/pmg /opt/safedep/pmg
ENTRYPOINT ["/opt/safedep/pmg/bin/pmg-entrypoint.sh", "dockerd-entrypoint.sh"]
EOF
}

finish() {
  if [ "$fails" -gt 0 ]; then
    echo "$fails check(s) failed"
    exit 1
  fi
  echo "all checks passed"
}
