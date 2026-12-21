# Helpers for the ECH check. Source it in the Playwright folder.
POL=/etc/opt/chrome_for_testing/policies/managed
IMG="mcr.microsoft.com/playwright:v${PW_VERSION}-noble"
DOH_JSON='{"DnsOverHttpsMode":"secure","DnsOverHttpsTemplates":"https://cloudflare-dns.com/dns-query"}'
ECH_OFF_JSON='{"EncryptedClientHelloEnabled": false}'

host_case() { # name build [proxy]
  CHECK_PROXY="${3:-}" node check.mjs "$1" "$2" | tee -a results.txt || true
}
host_policy() { # file json|off
  sudo mkdir -p "$POL"
  if [ "$2" = off ]; then sudo rm -f "$POL/$1"; else echo "$2" | sudo tee "$POL/$1" >/dev/null; fi
}
ctr_case() { # name build doh(0|1) ech_off(0|1) [proxy]
  local setup="mkdir -p $POL;"
  [ "$3" = 1 ] && setup+=" echo '$DOH_JSON' > $POL/doh.json;"
  [ "$4" = 1 ] && setup+=" echo '$ECH_OFF_JSON' > $POL/ech-off.json;"
  docker run --rm -v "$PWD:/work" -w /work -e CHECK_PROXY="${5:-}" "$IMG" \
    bash -c "$setup node check.mjs $1 $2" | tee -a results.txt || true
}
host_suite() { # suffix
  host_case "enf-shell-nopolicy-$1" shell
  host_case "enf-full-nopolicy-$1" full
  host_policy ech-off.json "$ECH_OFF_JSON"
  host_case "enf-full-policy-$1" full
  host_case "enf-shell-policy-$1" shell
  host_policy ech-off.json off
  host_case "enf-full-proxy-$1" full http://127.0.0.1:7777
}
ctr_suite() { # suffix doh(0|1)
  ctr_case "ctr-full-nopolicy-$1" full "$2" 0
  ctr_case "ctr-full-policy-$1" full "$2" 1
}
issuer_case() { # name build
  node issuer.mjs "$1" "$2" | tee -a results.txt || true
}
