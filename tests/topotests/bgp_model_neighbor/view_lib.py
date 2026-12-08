# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of the neighbor of views tests share, on top of
neighbor_lib: r1 (bgpd --model) runs l3vpn default's BGP (AS 65001) and the
view v1 (AS 65010), r2 and r3 (classic) peer with r1 by remote-as
external. Which of r1's instances talks to r2 or r3 is read at r2 or r3:
the AS they see (remoteAs). Routes of a view are not installed in zebra:
they are read in r1's view table and at the other router.
"""

import json
import time

from lib.mgmt_edit import edit_ok
from neighbor_lib import INSTANCE, R1, TOP, classic, neighbor

VIEW = "v1"
VIEW_AS = 65010
BASE_AS = INSTANCE["autonomous-system"]

# r2's and r3's networks, each announced by its classic instance
NET2 = "10.2.0.0/24"
NET3 = "10.3.0.0/24"

# The NOTIFICATIONs the other router shows (bgp_notify_subcode_str(), bgpd/bgp_debug.c).
ADMIN_SHUTDOWN = "Cease/Administrative Shutdown"
DECONFIGURED = "Cease/Peer De-configured"


def view(name=VIEW, asn=VIEW_AS, **leaves):
    """The view name of AS asn with leaves, as an entry of the list view:
    eBGP without policy, an administrative shutdown that stays one at the
    other end (no Hard Reset, RFC 8538), its NOTIFICATIONs in bgpd's log,
    connect-retry 1 s for its neighbors."""
    entry = {
        "name": name,
        "autonomous-system": asn,
        "ebgp-requires-policy": False,
        "send-hard-reset-on-administrative-reset": False,
        "log-neighbor-state-changes": True,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
    }
    entry.update(leaves)
    return entry


def view_path(name=VIEW):
    "The path of the view name below TOP (/frr-bgp:bgp)."
    return "/view[name='%s']" % name


def remove_view(r1, path="", name=VIEW):
    """Remove the node at path below the view name of r1 (the view itself
    for no path, also an absent node) and commit."""
    edit_ok(r1, "remove", TOP + view_path(name) + path)


def classic_external(router, local_as, network, extra=""):
    """router's classic instance with r1 as an external neighbor of any AS,
    tried every second, announcing network, plus the lines of extra."""
    classic(
        router,
        "router bgp %s\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " neighbor %s remote-as external\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        " exit-address-family\n%s" % (local_as, R1, R1, network, extra),
    )


def view_neighbor(router, address, name):
    """bgpd's answer about one neighbor of the view name, {} where the view
    has no such neighbor (bgpNoSuchNeighbor). A show that fails, an unknown
    view among them (bgpd answers it with an empty object), fails the test."""
    command = "show bgp view %s neighbors %s json" % (name, address)
    out = router.vtysh_cmd(command)
    try:
        reply = json.loads(out)
    except ValueError:
        reply = None
    assert isinstance(reply, dict), "%s: %r" % (command, out)
    if reply.get("bgpNoSuchNeighbor"):
        return {}
    assert address in reply, "%s: %r" % (command, out)
    return reply[address]


def talks_to(router, address, asn):
    """A check: router's session to address is Established and the other
    end speaks for AS asn (which of r1's instances it is)."""

    def check():
        got = neighbor(router, address)
        if got.get("bgpState") != "Established":
            return "%s: the session to %s is %s" % (
                router.name,
                address,
                got.get("bgpState"),
            )
        if got.get("remoteAs") != asn:
            return "%s: %s speaks for AS %s, not %s" % (
                router.name,
                address,
                got.get("remoteAs"),
                asn,
            )
        return None

    return check


def routes(router, name=None):
    "The IPv4 unicast prefixes of router's table, of the view name or of l3vpn default."
    command = "show bgp ipv4 unicast json"
    if name:
        command = "show bgp view %s ipv4 unicast json" % name
    return set(json.loads(router.vtysh_cmd(command) or "{}").get("routes", {}))


def has_route(router, prefix, present=True, name=None):
    "A check: router's table (of the view name, else of l3vpn default) has prefix or not."

    def check():
        got = routes(router, name)
        if (prefix in got) == present:
            return None
        return "%s%s: %s %s in %s" % (
            router.name,
            " view %s" % name if name else "",
            prefix,
            "missing" if present else "present",
            sorted(got),
        )

    return check


def paths_of(router, prefix):
    "The AS paths of router's paths to prefix (show bgp ipv4 unicast PREFIX json)."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix) or "{}")
    return [path.get("aspath", {}).get("string") for path in out.get("paths", [])]


def route_via(router, prefix, aspath):
    "A check: router has one path to prefix, with the AS path aspath."

    def check():
        got = paths_of(router, prefix)
        if got == [aspath]:
            return None
        return "%s: the AS paths to %s are %s, not [%r]" % (
            router.name,
            prefix,
            got,
            aspath,
        )

    return check


def stays_down(router, address, seconds=5):
    """A check: router's session to address has not been Established at any
    call since the first one, and the first call is seconds ago. Each call
    reads the state once; run it until it answers None."""
    first = []

    def check():
        now = time.monotonic()
        if not first:
            first.append(now)
        state = neighbor(router, address).get("bgpState")
        if state == "Established":
            first.append(None)
        if None in first:
            return "%s: the session to %s was Established" % (router.name, address)
        if now - first[0] < seconds:
            return "%s: down for %.1f s of %s" % (router.name, now - first[0], seconds)
        return None

    return check


def notifications_sent(lines, address):
    """The NOTIFICATIONs bgpd logged as sent to address in lines
    (bgp_notify_print(), bgpd/bgp_debug.c: with log-neighbor-state-changes)."""
    marker = "NOTIFICATION: sent to neighbor %s " % address
    return [line for line in lines if marker in line]


def md5_unexpected(router):
    """TcpExtTCPMD5Unexpected of router's kernel: segments with a TCP MD5
    option that arrived at a socket without a key for their source."""
    lines = router.cmd_raises("cat /proc/net/netstat").splitlines()
    for names, values in zip(lines[::2], lines[1::2]):
        if names.startswith("TcpExt:"):
            row = dict(zip(names.split()[1:], values.split()[1:]))
            return int(row["TCPMD5Unexpected"])
    raise AssertionError("%s: no TcpExt line in /proc/net/netstat" % router.name)


def md5_unexpected_grows(router, before):
    "A check: router's TcpExtTCPMD5Unexpected grew past before."

    def check():
        now = md5_unexpected(router)
        if now > before:
            return None
        return "%s: TCPMD5Unexpected stays at %s" % (router.name, now)

    return check


def not_in_rib(router, prefix):
    "A check: router's zebra has no route to prefix (a view installs none)."

    def check():
        out = json.loads(router.vtysh_cmd("show ip route %s json" % prefix) or "{}")
        if prefix not in out:
            return None
        return "%s: zebra has %s: %s" % (router.name, prefix, out[prefix])

    return check


def session_socket(router, address):
    """router's established BGP socket (local port 179, an accepted one)
    toward address, as ss -o shows it, None while there is not exactly one."""
    out = router.cmd("ss -tnoH state established '( sport = :179 )' dst %s" % address)
    lines = [line for line in out.splitlines() if line.strip()]
    return lines[0] if len(lines) == 1 else None


def keepalive_runs(router, address, runs):
    """A check: router's accepted socket toward address runs the TCP
    keepalive timer (runs) or no timer at all (not runs)."""

    def check():
        line = session_socket(router, address)
        if line is None:
            return "%s: no single accepted socket toward %s" % (router.name, address)
        if runs and "timer:(keepalive," in line:
            return None
        if not runs and "timer:(" not in line:
            return None
        return "%s: the socket toward %s: %s" % (router.name, address, line)

    return check
