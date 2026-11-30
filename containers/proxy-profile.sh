# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
# Proxy settings the sandbox entrypoint writes as the agent user. A root shell never loads them,
# because the agent can change them.
# /usr/bin/id, not PATH: the agent can write directories on a root shell's PATH.
recon_uid="$(/usr/bin/id -u 2>/dev/null)" || recon_uid=0
if [ -n "$recon_uid" ] && [ "$recon_uid" != 0 ] && [ -r /var/lib/recon-sandbox/proxy.sh ]; then
  . /var/lib/recon-sandbox/proxy.sh
fi
unset recon_uid
