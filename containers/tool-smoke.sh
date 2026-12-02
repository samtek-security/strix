#!/usr/bin/env bash
# Run every pinned sandbox tool once in a built image, the way the sandbox runs it: no network, no
# capabilities, no new privileges, as the pentester user. Download checksums are checked at build
# time; this proves each tool still starts after the image is slimmed, and that ZAP and the Go
# toolchain are gone. Usage: containers/tool-smoke.sh <image>
set -euo pipefail
image="${1:?usage: $0 <image>}"
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint bash "$image" -lc '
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
exit $fail'
