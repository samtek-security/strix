#!/usr/bin/env bash
# Run every pinned sandbox tool once in a built image, the way the sandbox runs it: no network, no
# capabilities, no new privileges, as the pentester user. Download checksums are checked at build
# time; this proves each tool still starts after the image is slimmed, that ZAP and the Go toolchain
# are gone, and that the real entrypoint reaches ready in stock and contained mode.
# Usage: containers/tool-smoke.sh [--no-caido] <image>
# --no-caido is for the contained image, built with SANDBOX_CAIDO=0: Caido must be absent, and the Docker
# entrypoint, which needs it, must refuse to start. The Docker entrypoint checks are skipped there.
set -euo pipefail
caido=1
if [ "${1:-}" = --no-caido ]; then caido=0; shift; fi
# One local image for every check: never a pull, and no retag mid-run can swap the build.
image="$(docker image inspect --format '{{.Id}}' "${1:?usage: $0 <image>}")"
limits=(--network none --cap-drop ALL --security-opt no-new-privileges --user 1000:1000)
run=(docker run "${limits[@]}")
status=0
"${run[@]}" --rm --env "SMOKE_CAIDO=$caido" --entrypoint bash "$image" -lc '
set -u
fail=0
check() { name="$1"; shift; if out="$("$@" 2>&1)"; then echo "ok    $name"; else echo "FAIL  $name: $(echo "$out" | tail -n1)"; fail=1; fi; }
for doc in ${SMOKE_CAIDO:+$([ "$SMOKE_CAIDO" = 1 ] && echo caido-cli/NOTICE)} gitleaks/LICENSE opengrep/LICENSE opengrep/SOURCE trivy/LICENSE trufflehog/LICENSE trufflehog/SOURCE trufflehog/source.tar.gz uv/LICENSE-MIT uv/LICENSE-APACHE; do
    check "$doc" test -s "/usr/share/doc/$doc"
done
# A notice must describe the binary that ships: one whole version the tool reports, prerelease and
# build suffixes included, has to equal its VERSION exactly. So 8.30.10 and 8.30.1-rc.1 never pass
# for 8.30.1.
notice() {
    tool="$1"; shift; out=""
    want="$(cat "/usr/share/doc/$tool/VERSION" 2>/dev/null)"
    if [ -n "$want" ] && out="$("$@" 2>&1)" \
        && printf "%s\n" "$out" | grep -oE "[0-9]+(\.[0-9]+)+(-[0-9A-Za-z.-]*[0-9A-Za-z])?(\+[0-9A-Za-z.-]*[0-9A-Za-z])?" \
            | grep -qxF -- "$want"; then
        echo "ok    $tool notice matches $want"
    else
        echo "FAIL  $tool notice: VERSION ${want:-missing}, binary reports $(printf "%s\n" "$out" | head -n1)"; fail=1
    fi
}
[ "$SMOKE_CAIDO" = 1 ] && notice caido-cli caido-cli --version
notice gitleaks gitleaks version
notice opengrep opengrep --version
notice trivy trivy --version
notice trufflehog trufflehog --version
notice uv uv --version
check nmap nmap --version
check ncat ncat --version
check sqlmap sqlmap --version
check sqlmap-limits python3 -I /usr/local/lib/recon/sqlmap/limit.py --check /usr/share/sqlmap
for entry in sqlmap "python3 /usr/share/sqlmap/sqlmap.py"; do
    if $entry -u http://127.0.0.1:9/ --data a=1 2>&1 | grep -q "unrecognized arguments: --data"; then
        echo "ok    $entry refuses --data"
    else echo "FAIL  $entry: took --data"; fail=1; fi
done
if python3 /usr/local/lib/recon/sqlmap/smoke_body.py 2>&1 | grep -q "Refused: a request with a body"; then
    echo "ok    sqlmap stops a request with a body where it is sent"
else echo "FAIL  sqlmap: a request with a body went out"; fail=1; fi
# And a plain GET with a test in it still goes out.
mkdir -p /tmp/page && echo hello > /tmp/page/index.html
python3 -m http.server 8099 --bind 127.0.0.1 --directory /tmp/page >/tmp/page.log 2>&1 & page=$!
for _ in $(seq 1 20); do curl -s -o /dev/null http://127.0.0.1:8099/ && break; sleep 0.5; done
sqlmap -u "http://127.0.0.1:8099/?id=1" -p id --output-dir /tmp/page.out >/tmp/sqlmap.log 2>&1
kill "$page"
if grep -q "GET /?id=1.*AND" /tmp/page.log && ! grep -q "Refused:" /tmp/sqlmap.log; then echo "ok    sqlmap sends a reading request"
else echo "FAIL  sqlmap: $(tail -n1 /tmp/sqlmap.log)"; fail=1; fi
# A redirect to an address that names an action is not followed.
python3 /usr/local/lib/recon/sqlmap/smoke_pages.py >/tmp/pages.log 2>&1 & page=$!
for _ in $(seq 1 20); do curl -s -o /dev/null http://127.0.0.1:8098/ && break; sleep 0.5; done
sqlmap -u "http://127.0.0.1:8098/old?id=1" -p id --output-dir /tmp/old.out >/tmp/sqlmap-old.log 2>&1
sqlmap -u "http://127.0.0.1:8098/firewall?id=1" -p id --output-dir /tmp/firewall.out >/tmp/sqlmap-firewall.log 2>&1
kill "$page"
if grep -q "GET /old?id=1" /tmp/pages.log && grep -q "Refused:" /tmp/sqlmap-old.log && ! grep -q "GET /delete" /tmp/pages.log; then
    echo "ok    sqlmap stops at a redirect to an action"
else echo "FAIL  sqlmap: redirect, $(tail -n1 /tmp/sqlmap-old.log)"; fail=1; fi
# Behind a firewall it goes on with its own tests: no probe, none rewritten, none with a comment.
# The output still says that something blocked them.
if grep -q "WAF/IPS identified" /tmp/sqlmap-firewall.log && grep -q "GET /firewall.*AND" /tmp/pages.log && \
    grep -q "do not appear to be injectable" /tmp/sqlmap-firewall.log && grep -q "403 (Forbidden)" /tmp/sqlmap-firewall.log && ! grep -q "with tamper script" /tmp/sqlmap-firewall.log && \
    ! grep -qi "xp_cmdshell\|GET /firewall.*\(%2F%2A\|/\*\|%23\|--\)" /tmp/pages.log; then
    echo "ok    sqlmap does not rewrite its tests to pass a firewall"
else echo "FAIL  sqlmap: firewall, $(tail -n1 /tmp/sqlmap-firewall.log)"; fail=1; fi
for program in "-m extra.esperanto" extra/boundarycheck/boundarycheck.py thirdparty/identywaf/identYwaf.py; do
    if (cd /usr/share/sqlmap && python3 $program http://127.0.0.1:9/ 2>&1) | grep -q "No module named\|No such file\|Refused:"; then
        echo "ok    sqlmap: $program does not start"
    else echo "FAIL  sqlmap: $program started"; fail=1; fi
done
check nuclei nuclei -version
if command -v subfinder >/dev/null 2>&1; then echo "FAIL  subfinder: must not be installed, its sources are public hosts"; fail=1; else echo "ok    subfinder absent"; fi
check ffuf ffuf -V
check httpx httpx -version
check katana katana -version
if command -v vulnx >/dev/null 2>&1; then echo "FAIL  vulnx: must not be installed, its search reaches a public API"; fail=1; else echo "ok    vulnx absent"; fi
if command -v interactsh-client >/dev/null 2>&1; then echo "FAIL  interactsh-client: must not be installed (recon#3451)"; fail=1; else echo "ok    interactsh-client absent"; fi
for tool in naabu arjun gospider; do
    if command -v "$tool" >/dev/null 2>&1; then echo "FAIL  $tool: must not be installed (recon#5174)"; fail=1; else echo "ok    $tool absent"; fi
done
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
if command -v wapiti >/dev/null 2>&1 || python3 -c "import wapitiCore" >/dev/null 2>&1; then echo "FAIL  wapiti: must not be installed, it submits every form (recon#5031)"; fail=1; else echo "ok    wapiti absent"; fi
check opengrep opengrep --version
check bandit bandit --version
check jshint jshint --version
[ "$SMOKE_CAIDO" = 1 ] && check caido-cli caido-cli --version
check jwt_tool test -x "$(command -v jwt_tool)"
check js_snooper test -x /home/pentester/tools/JS-Snooper/js_snooper.sh
check jsniper test -x /home/pentester/tools/jsniper.sh/jsniper.sh
check uv uv --version
check chromium chromium --version
check python3 python3 --version
check node node --version
check gcc gcc --version
if [ "$SMOKE_CAIDO" = 1 ]; then
    check caido_api python3 -c "import caido_api"
else
    for name in caido-cli caido_api caido_sdk_client; do
        if command -v "$name" >/dev/null 2>&1 || python3 -c "import $name" >/dev/null 2>&1; then echo "FAIL  $name is present in a Caido-free image"; fail=1; else echo "ok    $name absent"; fi
    done
fi
check "nuclei templates" test -d /home/pentester/nuclei-templates
if command -v zaproxy >/dev/null 2>&1 || dpkg -s zaproxy >/dev/null 2>&1; then echo "FAIL  zaproxy is still installed"; fail=1; else echo "ok    zaproxy absent"; fi
if command -v go >/dev/null 2>&1; then echo "FAIL  the Go toolchain is still installed"; fail=1; else echo "ok    go absent"; fi
exit $fail' || status=1

# The entrypoint must reach ready offline. Contained mode gets a throwaway gateway CA, added to a
# copy of the image's system bundle, as the engine provides both. The files go in with docker cp, so
# a remote daemon works too. Only containers this run created are inspected or removed.
work="$(mktemp -d)"
ids=()
trap '[ ${#ids[@]} -eq 0 ] || docker rm -f "${ids[@]}" >/dev/null 2>&1; rm -rf "$work"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=smoke-gateway-ca \
  -addext basicConstraints=critical,CA:TRUE -keyout "$work/ca.key" -out "$work/recon-egress-ca.pem" 2>/dev/null
"${run[@]}" --rm --entrypoint cat "$image" /etc/ssl/certs/ca-certificates.crt > "$work/ca-certificates.crt"
cat "$work/recon-egress-ca.pem" >> "$work/ca-certificates.crt"
mkdir -m 0755 "$work/recon-ca" && mv "$work/recon-egress-ca.pem" "$work/recon-ca/"
chmod 0444 "$work/recon-ca/recon-egress-ca.pem" "$work/ca-certificates.crt"
contained=(-e RECON_EGRESS_UPSTREAM=http://gateway:8888)
# start <files> <args...>: create a container with the given CA files copied in and start it. files
# is none, ca (the CA alone), or trusted (the CA and the bundle that trusts it).
start() {
  files="$1"; shift
  id="$(docker create "${limits[@]}" "$@" "$image" tail -f /dev/null)" || return 1
  ids+=("$id")
  if [ "$files" != none ]; then docker cp "$work/recon-ca" "$id:/recon-ca" >/dev/null || return 1; fi
  if [ "$files" = trusted ]; then docker cp "$work/ca-certificates.crt" "$id:/etc/ssl/certs/ca-certificates.crt" >/dev/null || return 1; fi
  docker start "$id" >/dev/null
}
# ready: wait for the ready marker; false once the container stops.
ready() {
  for _ in $(seq 1 60); do
    if docker exec "$id" test -f /tmp/recon-agent-ready 2>/dev/null; then return 0; fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$id")" != true ]; then return 1; fi
    sleep 1
  done
  return 1
}
boot() {
  mode="$1"; files="$2"; shift 2
  # The engine runs the sandbox with this command after the entrypoint.
  if ! start "$files" "$@"; then echo "FAIL  entrypoint ($mode): could not set up the container"; return 1; fi
  if ! ready; then echo "FAIL  entrypoint not ready ($mode): $(docker logs "$id" 2>&1 | tail -n1)"; return 1; fi
  echo "ok    entrypoint ready ($mode)"
}
# refuse: contained startup without a CA the system bundle trusts must stop before ready.
refuse() {
  mode="$1"; files="$2"; want="$3"
  if ! start "$files" "${contained[@]}"; then echo "FAIL  entrypoint ($mode): could not set up the container"; return 1; fi
  local state marker_dir poll retry absent observation
  marker_dir="$(mktemp -d "$work/marker.XXXXXX")" || return 1
  absent="absent:$id:${marker_dir##*/}"
  for ((poll=0; poll<=60; poll++)); do
    state="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$id")" || return 1
    if [[ "$state" != "running 0" && ! "$state" =~ ^exited\ [1-9][0-9]*$ ]]; then
      echo "FAIL  entrypoint ($mode) did not stop with an error"; return 1
    fi
    if [[ "$state" != "running 0" ]]; then break; fi
    observation="$(docker exec "$id" sh -c '
      [ -x "${1%/*}" ] || exit 1
      if [ -e "$1" ] || [ -L "$1" ]; then echo present; else printf "%s\n" "$2"; fi
    ' sh /tmp/recon-agent-ready "$absent")" || {
      # The entrypoint can stop between the inspect above and this exec. Only a confirmed nonzero exit
      # continues to the final checks; anything else is an uncertain observation.
      # A probe that printed anything before it failed saw the marker or an unknown state: refuse it.
      if [[ -n "$observation" && "$observation" != "$absent" ]]; then echo "FAIL  entrypoint ($mode): the failed probe printed output"; return 1; fi
      state="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$id")" || return 1
      # docker can interrupt the exec after the complete absence token while inspect still reports the
      # container running. That is a stop in progress, so look again a bounded number of times; a
      # container that stays running, or a probe that printed anything else, still fails.
      if [[ "$observation" == "$absent" ]]; then
        retry=0
        while [[ "$state" == "running 0" ]] && ((retry < 5)); do
          retry=$((retry + 1))
          sleep 1
          state="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$id")" || return 1
        done
      fi
      if [[ "$state" =~ ^exited\ [1-9][0-9]*$ ]]; then break; fi
      echo "FAIL  entrypoint ($mode): ready marker present or observation uncertain"; return 1
    }
    if [[ "$observation" != "$absent" ]]; then
      echo "FAIL  entrypoint ($mode): ready marker present or observation uncertain"; return 1
    fi
    if ((poll == 60)); then echo "FAIL  entrypoint ($mode) still running"; return 1; fi
    sleep 1
  done
  # Only the stopped container's successfully copied directory proves final absence.
  if ! docker cp "$id:/tmp/." "$marker_dir" >/dev/null 2>&1 || [ ! -x "$marker_dir" ]; then
    echo "FAIL  entrypoint ($mode): could not check ready marker"; return 1
  fi
  if [ -e "$marker_dir/recon-agent-ready" ] || [ -L "$marker_dir/recon-agent-ready" ]; then
    echo "FAIL  entrypoint ($mode) signalled ready before it stopped"; return 1
  fi
  if ! docker logs "$id" >"$work/refusal.log" 2>&1 || ! grep -Fxq -- "$want" "$work/refusal.log"; then echo "FAIL  entrypoint ($mode) stopped without: $want"; return 1; fi
  echo "ok    entrypoint refused ($mode)"
}
if [ "$caido" = 0 ]; then
  # The build's own audit, run again over this image as root so no directory is skipped: a Caido file
  # outside PATH, or a notice inside another tool's licence, fails here the same way.
  if audit="$(docker run "${limits[@]}" --user 0 --cap-add DAC_READ_SEARCH --rm -i --entrypoint sh "$image" -s / < "$(dirname "$0")/check-no-caido.sh" 2>&1)"; then
    echo "ok    no Caido anywhere in the image"
  else
    echo "FAIL  Caido audit: $(tail -n3 <<<"$audit" | tr '\n' ' ')"; status=1
  fi
  # No Caido, so the Docker entrypoint must stop with its own error rather than wait for a sidecar.
  # Run detached and poll: an entrypoint that keeps running would otherwise hang this check on the
  # very regression it exists to report.
  id="$(docker run -d "${limits[@]}" "$image")" || { echo "FAIL  entrypoint could not start"; status=1; exit $status; }
  ids+=("$id")
  rc=""
  for _ in $(seq 1 30); do
    state="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$id" 2>/dev/null)" || state=""
    case "$state" in
      exited*) rc="${state#exited }"; break ;;
      running*) sleep 1 ;;
      *) break ;;
    esac
  done
  out="$(docker logs "$id" 2>&1)"
  if [ -z "$rc" ]; then
    echo "FAIL  entrypoint still running after 30s (removing it): $(tail -n1 <<<"$out")"; status=1
  elif [ "$rc" = 2 ] && grep -qF "has no Caido" <<<"$out"; then echo "ok    entrypoint refuses without Caido"
  else echo "FAIL  entrypoint did not refuse cleanly (exit $rc): $(tail -n1 <<<"$out")"; status=1
  fi
  exit $status
fi
boot stock none || status=1
if boot contained trusted "${contained[@]}"; then
  # Contained mode must route through the gateway, not the in-sandbox Caido.
  if docker exec "$id" grep -qx 'export http_proxy=http://gateway:8888' /var/lib/recon-sandbox/proxy.sh; then
    echo "ok    contained proxy is the gateway"
  else
    echo "FAIL  contained proxy is not the gateway"; status=1
  fi
else
  status=1
fi
refuse "contained, no CA" none "ERROR: contained egress gateway CA is missing; refusing to start." || status=1
refuse "contained, untrusted CA" ca "ERROR: the system CA bundle does not trust the egress gateway CA; refusing to start." || status=1
exit $status
