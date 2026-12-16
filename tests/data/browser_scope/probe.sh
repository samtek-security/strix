#!/bin/bash
# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
# Runs inside the sandbox image: start the probe sites, the stand-in gateway and the refusal
# listener, then open each URL argument with the sandbox's browser CLI.
python3 -I /probe/sites.py /out/hits.log &
python3 -I /probe/gateway.py &
python3 -I /refusals.py 48081 /out/refusals.jsonl &
sleep 1
ip=$(hostname -i | cut -d' ' -f1)
export AGENT_BROWSER_EXECUTABLE_PATH=/usr/bin/chromium
export AGENT_BROWSER_ARGS="--no-sandbox,--unsafely-treat-insecure-origin-as-secure=http://in.test:8000"
browser=/home/pentester/.npm-global/lib/node_modules/agent-browser/bin/agent-browser-linux-x64
for url in "$@"; do
  timeout 30 "$browser" open "${url//@IP@/$ip}" >/dev/null 2>&1
  sleep 4
  echo "title $(timeout 10 "$browser" get title 2>/dev/null | tail -1)"
done
timeout 10 "$browser" close >/dev/null 2>&1
