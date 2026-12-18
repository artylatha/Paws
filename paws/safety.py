"""Safe-by-default controls.

PAWS is a pre-release verification tool for applications you own. It will
refuse to send a single request to a host that is not on the target
profile's allow-list, and the allow-list itself may only contain loopback,
private-network or explicitly lab-named hosts unless the operator passes
``--i-own-this-target`` (which is logged in the report).
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

LAB_SUFFIXES = (".test", ".local", ".lab", ".internal", ".localhost")


class TargetNotAllowed(RuntimeError):
    pass


def host_of(url: str) -> str:
    host = urlsplit(url).hostname
    if not host:
        raise TargetNotAllowed(f"cannot parse host from {url!r}")
    return host.lower()


def is_lab_host(host: str) -> bool:
    if host in ("localhost",) or host.endswith(LAB_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        # Docker-compose service names have no dots (e.g. "passkeybank")
        return "." not in host


def validate_allow_list(allow_hosts: list[str], *, owner_override: bool = False) -> None:
    for h in allow_hosts:
        if not is_lab_host(h.lower()) and not owner_override:
            raise TargetNotAllowed(
                f"allow-list entry {h!r} is not a lab host. PAWS only scans systems you own; "
                "re-run with --i-own-this-target if this is your own staging system.")


def assert_allowed(url: str, allow_hosts: list[str]) -> None:
    host = host_of(url)
    if host not in {h.lower() for h in allow_hosts}:
        raise TargetNotAllowed(f"host {host!r} is not in the target allow-list {allow_hosts}")
