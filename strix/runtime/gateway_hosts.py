# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Host entries for the contained egress gateway, read from a reviewed file.

Lab targets that share one address need a name each, so the browser keeps a separate cookie jar
per target. The gateway resolves target names itself, so an entry in its hosts file is enough.
Only names under ``.test`` are accepted: that name space is reserved and never resolves in public
DNS, so an entry can add a lab name but never shadow a model, control-plane or customer host.
"""

from __future__ import annotations

import ipaddress
import os
import re
import stat


ENV = "RECON_GATEWAY_HOSTS_FILE"
MAX_ENTRIES = 64
# Cloud metadata endpoints outside link-local space, and NAT64 prefixes, which can carry any IPv4
# address (a link-local one included) inside an IPv6 one.
_REFUSED = tuple(
    ipaddress.ip_network(n)
    for n in (
        "fd00:ec2::254/128",  # AWS, IPv6
        "fd20:ce::254/128",  # Google, IPv6
        "100.100.100.200/32",  # Alibaba
        "192.0.0.192/32",  # Oracle
        "64:ff9b::/96",
        "64:ff9b:1::/48",
    )
)
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _check_name(name: str) -> None:
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or labels[-1] != "test":
        raise ValueError(f"gateway host name {name!r} must be a lowercase name under .test")
    if not all(_LABEL.match(label) for label in labels):
        raise ValueError(f"gateway host name {name!r} must be a lowercase name under .test")


def _check_address(name: str, text: str) -> str:
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError(f"gateway host {name!r} has no valid address: {text!r}") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        raise ValueError(f"gateway host {name!r} uses an IPv4-mapped address: {text!r}")
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
        or any(addr in net for net in _REFUSED)
    ):
        raise ValueError(f"gateway host {name!r} points at a refused address: {text!r}")
    return str(addr)


def parse(text: str) -> dict[str, str]:
    """``name address`` per line; blank lines and ``#`` comments are ignored."""
    hosts: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) != 2:
            raise ValueError(f"gateway hosts line {number} is not 'name address': {raw!r}")
        name, address = fields
        _check_name(name)
        if name in hosts:
            raise ValueError(f"gateway host name {name!r} is listed twice")
        hosts[name] = _check_address(name, address)
        if len(hosts) > MAX_ENTRIES:
            raise ValueError(f"gateway hosts file lists more than {MAX_ENTRIES} names")
    return hosts


def load_from_env() -> dict[str, str]:
    """The entries named by ``RECON_GATEWAY_HOSTS_FILE``, or none when it is unset.

    A set but unreadable, writable-by-others or malformed file raises, so a run never starts with
    a partial set of names.
    """
    path = os.environ.get(ENV, "").strip()
    if not path:
        return {}
    try:
        # Non-blocking, so a FIFO with no writer is refused below rather than hanging the run.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ValueError(f"{ENV} {path!r} is not readable: {exc}") from exc
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise ValueError(f"{ENV} {path!r} is not a regular file")
    if stat.S_IMODE(info.st_mode) & 0o022:
        os.close(fd)
        raise ValueError(f"{ENV} {path!r} must not be writable by group or other")
    with os.fdopen(fd, encoding="utf-8") as handle:
        text = handle.read(64 * 1024 + 1)
    if len(text) > 64 * 1024:
        raise ValueError(f"{ENV} {path!r} is larger than 64 KiB")
    return parse(text)
