#!/usr/bin/env bash
# Run every pinned sandbox tool once in a built image, the way the sandbox runs it: no network, no
# capabilities, no new privileges, as the pentester user. Download checksums are checked at build
# time; this proves each tool still starts after the image is slimmed, that ZAP and the Go toolchain
# are gone, and that the real entrypoint reaches ready in stock and contained mode.
# Usage: containers/tool-smoke.sh <image>
set -euo pipefail
image="${1:?usage: $0 <image>}"
run=(docker run --network none --cap-drop ALL --security-opt no-new-privileges)
status=0
"${run[@]}" --rm --entrypoint bash "$image" -lc '
set -u
fail=0
check() { name="$1"; shift; if out="$("$@" 2>&1)"; then echo "ok    $name"; else echo "FAIL  $name: $(echo "$out" | tail -n1)"; fail=1; fi; }
check nmap nmap --version
check ncat ncat --version
check sqlmap sqlmap --version
check nuclei nuclei -version
check subfinder subfinder -version
check naabu naabu -version
check ffuf ffuf -V
check httpx httpx -version
check katana katana -version
check vulnx vulnx version
check gospider gospider --version
check interactsh-client interactsh-client -version
check arjun arjun --help
check dirsearch dirsearch --version
check wafw00f wafw00f --version
check retire retire --version
check eslint eslint --version
check js-beautify js-beautify --version
check ast-grep ast-grep --version
check sg sg --version
check tree-sitter tree-sitter --version
check "tree-sitter parse" sh -c "echo \"let a = 1;\" > /tmp/smoke.js && tree-sitter parse -q /tmp/smoke.js"
check recon-browser recon-browser --version
check trufflehog trufflehog --version
check gitleaks gitleaks version
check trivy trivy --version
check wapiti wapiti --version
check opengrep opengrep --version
check bandit bandit --version
check jshint jshint --version
check caido-cli caido-cli --version
check jwt_tool test -x "$(command -v jwt_tool)"
check js_snooper test -x /home/pentester/tools/JS-Snooper/js_snooper.sh
check jsniper test -x /home/pentester/tools/jsniper.sh/jsniper.sh
check uv uv --version
check chromium chromium --version
check python3 python3 --version
check node node --version
check gcc gcc --version
check caido_api python3 -c "import caido_api"
check "nuclei templates" test -d /home/pentester/nuclei-templates
if command -v zaproxy >/dev/null 2>&1 || dpkg -s zaproxy >/dev/null 2>&1; then echo "FAIL  zaproxy is still installed"; fail=1; else echo "ok    zaproxy absent"; fi
if command -v go >/dev/null 2>&1; then echo "FAIL  the Go toolchain is still installed"; fail=1; else echo "ok    go absent"; fi
exit $fail' || status=1

# The entrypoint must reach ready offline. Contained mode gets a throwaway gateway CA, added to a
# copy of the image's system bundle, as the engine mounts both.
work="$(mktemp -d)"
names=()
trap 'docker rm -f "${names[@]}" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=smoke-gateway-ca \
  -addext basicConstraints=critical,CA:TRUE -keyout "$work/ca.key" -out "$work/recon-egress-ca.pem" 2>/dev/null
"${run[@]}" --rm --entrypoint cat "$image" /etc/ssl/certs/ca-certificates.crt > "$work/bundle.crt"
cat "$work/recon-egress-ca.pem" >> "$work/bundle.crt"
chmod 0444 "$work/recon-egress-ca.pem" "$work/bundle.crt"
boot() {
  mode="$1"; shift
  name="tool-smoke-$mode-$$"
  names+=("$name")
  # The engine runs the sandbox with this command after the entrypoint.
  "${run[@]}" -d --name "$name" "$@" "$image" tail -f /dev/null >/dev/null
  for _ in $(seq 1 60); do
    if docker exec "$name" test -f /tmp/recon-agent-ready 2>/dev/null; then echo "ok    entrypoint ready ($mode)"; return 0; fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ]; then break; fi
    sleep 1
  done
  echo "FAIL  entrypoint not ready ($mode): $(docker logs "$name" 2>&1 | tail -n1)"
  return 1
}
boot stock || status=1
boot contained -e RECON_EGRESS_UPSTREAM=http://gateway:8888 \
  -v "$work/recon-egress-ca.pem:/recon-ca/recon-egress-ca.pem:ro" \
  -v "$work/bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro" || status=1
exit $status
