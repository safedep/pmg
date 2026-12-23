#!/bin/bash
# trust.sh starts a runner image with dockerd through pmg-entrypoint.sh, and
# checks that pmg-runc gives the PMG CA to docker run, docker exec and a RUN
# step of docker build. It also checks that the runner does not use pmg-runc
# when PMG_CONTAINER_TRUST is off.
#
# Usage: test/container/trust.sh <pmg-image>
# The PMG image is a build of the Dockerfile at the root of the repository.
# shellcheck disable=SC2016 # the shells in the containers expand these
set -euo pipefail

PMG_IMAGE=${1:?usage: $0 <pmg-image>}
# shellcheck source-path=SCRIPTDIR
. "$(dirname "$0")/lib.sh"
NODE_IMAGE=node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a

# probe stops with an error when a CA variable is not under /dev/pmg-ca or a
# CA file is missing.
probe='for v in SSL_CERT_FILE REQUESTS_CA_BUNDLE PIP_CERT NODE_EXTRA_CA_CERTS; do eval "p=\${$v:-}"; echo "$v=$p"; case $p in /dev/pmg-ca/*) ;; *) exit 1 ;; esac; done; test -s /dev/pmg-ca/ca.pem && test -s /dev/pmg-ca/ca-bundle.pem'

build_runner_image

start_runner pmg-trust-on -e PMG_CONTAINER_TRUST=1
check "docker run gets the PMG CA" in_runner docker run --rm "$NODE_IMAGE" sh -c "$probe"
in_runner docker run -d --name job "$NODE_IMAGE" sleep 600 >/dev/null
check "docker exec gets the PMG CA" in_runner docker exec job sh -c "$probe"
check "docker build RUN step gets the PMG CA" in_runner sh -c 'mkdir -p /tmp/b && cat >/tmp/b/Dockerfile && docker build --no-cache --progress plain /tmp/b' <<EOF
FROM $NODE_IMAGE
RUN $probe
EOF
check "npm install of an allowed package succeeds" in_runner docker run --rm "$NODE_IMAGE" sh -c 'cd /tmp && npm install --no-audit --no-fund is-number@7.0.0'
check "npm install of a malicious package is blocked" in_runner sh -c "docker run --rm $NODE_IMAGE sh -c 'cd /tmp && npm install --no-audit --no-fund safedep-test-pkg@0.1.3' >/tmp/bad.log 2>&1; cat /tmp/bad.log; grep -q E403 /tmp/bad.log"
stop_runner

start_runner pmg-trust-off
check "runc is not pmg-runc when PMG_CONTAINER_TRUST is off" in_runner sh -c '[ "$(readlink /usr/local/sbin/runc)" != /opt/safedep/pmg/bin/pmg-runc ]'
stop_runner

finish
