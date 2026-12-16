#!/bin/bash
# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
set -e

CAIDO_PORT=48080
CAIDO_LOG="/tmp/caido_startup.log"

if [ ! -f /app/certs/ca.p12 ]; then
  echo "ERROR: CA certificate file /app/certs/ca.p12 not found."
  exit 1
fi

# Caido registers an OAuth client with its cloud (api.caido.io) at every start, and 0.56 has no flag
# or setting to turn that off (--no-sync does not). Through the sandbox's proxy that call reaches the
# egress gateway, which denies it as out of scope and counts it toward the engagement's RoE-violation
# stop before the agent has acted. Caido's own client therefore gets a proxy that refuses every
# connection, so the call fails inside the container. Its proxy listener forwards without the
# environment's proxy, so traffic sent through Caido is unaffected.
CAIDO_NO_EGRESS=http://127.0.0.1:9

env http_proxy="$CAIDO_NO_EGRESS" https_proxy="$CAIDO_NO_EGRESS" all_proxy="$CAIDO_NO_EGRESS" \
    HTTP_PROXY="$CAIDO_NO_EGRESS" HTTPS_PROXY="$CAIDO_NO_EGRESS" ALL_PROXY="$CAIDO_NO_EGRESS" \
    no_proxy= NO_PROXY= \
caido-cli --listen 0.0.0.0:${CAIDO_PORT} \
          --allow-guests \
          --no-logging \
          --no-open \
          --import-ca-cert /app/certs/ca.p12 \
          --import-ca-cert-pass "" > "$CAIDO_LOG" 2>&1 &

CAIDO_PID=$!
echo "Started Caido with PID $CAIDO_PID on port $CAIDO_PORT"

echo "Waiting for Caido API to be ready..."
CAIDO_READY=false
for i in {1..30}; do
  if ! kill -0 $CAIDO_PID 2>/dev/null; then
    echo "ERROR: Caido process died while waiting for API (iteration $i)."
    echo "=== Caido log ==="
    cat "$CAIDO_LOG" 2>/dev/null || echo "(no log available)"
    exit 1
  fi

  if curl -s -o /dev/null -w "%{http_code}" http://localhost:${CAIDO_PORT}/graphql/ | grep -qE "^(200|400)$"; then
    echo "Caido API is ready (attempt $i)."
    CAIDO_READY=true
    break
  fi
  sleep 1
done

if [ "$CAIDO_READY" = false ]; then
  echo "ERROR: Caido API did not become ready within 30 seconds."
  echo "Caido process status: $(kill -0 $CAIDO_PID 2>&1 && echo 'running' || echo 'dead')"
  echo "=== Caido log ==="
  cat "$CAIDO_LOG" 2>/dev/null || echo "(no log available)"
  exit 1
fi

sleep 2

echo "Caido is up — host bootstraps the guest token + project via the Python SDK."

# CONTAINED egress (P0-2, docs/SPEC-sandbox-containment.md): when RECON_EGRESS_UPSTREAM is set, the
# sandbox is sealed on an internal-only network and its ONLY egress is the trusted gateway. Point the
# system proxy AND the browser at the gateway instead of the in-container Caido (which would dial the
# target directly and has no route on a sealed network). Capture happens at the gateway (mitmproxy,
# A2). Unset => stock behaviour (proxy through the in-container Caido).
# The system stores stay root-owned. In contained mode the engine adds the gateway CA to the system
# bundle before the container starts; Java, when the image has it, gets a runtime copy of its store,
# loaded by proxy.sh. Rebuilt from the system store on every start, so a restart does not stack copies.
RUNTIME_DIR=/var/lib/recon-sandbox
JAVA_TRUST=""
if [ -f /etc/ssl/certs/java/cacerts ] && command -v keytool >/dev/null 2>&1; then
  JAVA_TRUST="$RUNTIME_DIR/cacerts"
  cp /etc/ssl/certs/java/cacerts "$JAVA_TRUST"
  chmod 0644 "$JAVA_TRUST"
fi

if [ -n "${RECON_EGRESS_UPSTREAM:-}" ]; then
  GATEWAY_CA=/recon-ca/recon-egress-ca.pem
  if [ ! -s "$GATEWAY_CA" ]; then
    echo "ERROR: contained egress gateway CA is missing; refusing to start."
    exit 1
  fi
  if ! openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt "$GATEWAY_CA" >/dev/null 2>&1; then
    echo "ERROR: the system CA bundle does not trust the egress gateway CA; refusing to start."
    exit 1
  fi
  if [ -n "$JAVA_TRUST" ]; then
    keytool -importcert -noprompt -keystore "$JAVA_TRUST" -storepass changeit -alias recon-egress-ca \
      -file "$GATEWAY_CA" >/dev/null
  fi
  PROXY_URL="${RECON_EGRESS_UPSTREAM}"
  echo "recon: CONTAINED egress -> routing the sandbox through the gateway ${PROXY_URL} (Caido bypassed)"
else
  PROXY_URL="http://127.0.0.1:${CAIDO_PORT}"
fi

echo "Configuring system-wide proxy settings..."

# Root never reads what the agent user writes: /etc/profile.d/proxy.sh is a root-owned stub that
# loads this file only for a non-root shell, and wget finds its settings through WGETRC.
cat << EOF | tee "$RUNTIME_DIR/proxy.sh"
export http_proxy=${PROXY_URL}
export https_proxy=${PROXY_URL}
export HTTP_PROXY=${PROXY_URL}
export HTTPS_PROXY=${PROXY_URL}
export ALL_PROXY=${PROXY_URL}
export NO_PROXY=localhost,127.0.0.1
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
export WGETRC=${RUNTIME_DIR}/wgetrc
EOF
if [ -n "$JAVA_TRUST" ]; then
  echo "export JAVA_TOOL_OPTIONS=\"-Djavax.net.ssl.trustStore=${JAVA_TRUST} -Djavax.net.ssl.trustStorePassword=changeit\"" \
    | tee -a "$RUNTIME_DIR/proxy.sh" >/dev/null
fi

cat << EOF | tee "$RUNTIME_DIR/wgetrc"
use_proxy=yes
http_proxy=${PROXY_URL}
https_proxy=${PROXY_URL}
EOF

# agent-browser (Chromium) ignores http_proxy env, so in contained mode pass the gateway explicitly
# via --proxy-server (comma-appended to the existing browser args). Written to the proxy settings
# every login shell and the recon-browser wrapper load, so it reaches the browser however it is
# launched.
if [ -n "${RECON_EGRESS_UPSTREAM:-}" ]; then
  BROWSER_ARGS="${AGENT_BROWSER_ARGS:+${AGENT_BROWSER_ARGS},}--proxy-server=${PROXY_URL}"
  echo "export AGENT_BROWSER_ARGS=\"${BROWSER_ARGS}\"" | tee -a "$RUNTIME_DIR/proxy.sh" >/dev/null
  export AGENT_BROWSER_ARGS="${BROWSER_ARGS}"
  echo "recon: browser proxy-server -> ${PROXY_URL}"
fi

echo "source /etc/profile.d/proxy.sh" >> ~/.bashrc
echo "source /etc/profile.d/proxy.sh" >> ~/.zshrc

source /etc/profile.d/proxy.sh

echo "✅ System-wide proxy configuration complete"

echo "Adding CA to browser trust store..."
mkdir -p /home/pentester/.pki/nssdb
certutil -N -d sql:/home/pentester/.pki/nssdb --empty-password
certutil -A -n "Testing Root CA" -t "C,," -i /app/certs/ca.crt -d sql:/home/pentester/.pki/nssdb
if [ -n "${RECON_EGRESS_UPSTREAM:-}" ]; then
  certutil -A -n "Recon Egress Gateway CA" -t "C,," \
    -i /recon-ca/recon-egress-ca.pem -d sql:/home/pentester/.pki/nssdb
fi
echo "✅ CA added to browser trust store"

mkdir -p /workspace/.agent-browser-screenshots

# The browser's scope policy sends every out-of-scope request here; it answers 403 and records it.
# Stopped, it loses records but never scope: the browser then gets a refused connection.
/usr/bin/python3 -I /usr/local/lib/recon/browser-refusals.py 48081 \
  /var/lib/recon-sandbox/browser-refusals.jsonl >/dev/null 2>&1 &
# Ready only once it listens: a request sent before then is still refused, but not recorded.
refusals_up=""
for _ in $(seq 1 50); do
  if (: </dev/tcp/127.0.0.1/48081) 2>/dev/null; then refusals_up=1; break; fi
  sleep 0.1
done
if [ -z "$refusals_up" ]; then
  echo "ERROR: the browser refusal listener did not start on 127.0.0.1:48081."
  exit 1
fi

touch /tmp/recon-agent-ready
echo "✅ Container ready"

cd /workspace
exec "$@"
