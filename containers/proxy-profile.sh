# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
# Proxy settings the sandbox entrypoint writes as the agent user. A root shell never loads them,
# because the agent can change them.
if [ "$(id -u)" != 0 ] && [ -r /var/lib/recon-sandbox/proxy.sh ]; then
  . /var/lib/recon-sandbox/proxy.sh
fi
