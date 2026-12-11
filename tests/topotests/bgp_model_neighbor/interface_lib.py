# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of the interface neighbor tests share, on top of
neighbor_lib: r1 and r2 (bgpd --model) with two links, each
router on frr-two-links.conf:

- r1-eth0 to r2-eth0 without an IPv4 address: an interface neighbor there
  runs over the IPv6 link-local addresses (RFC 8950), learned from the
  router advertisements bgpd asks zebra for;
- r1-eth1 (10.0.0.0/31) to r2-eth1 (10.0.0.1/31): an interface neighbor
  there derives the IPv4 address of the other end, unless ipv6-only; r2
  sends router advertisements on r2-eth1 by itself, so that r1 learns its
  link-local address also where r2 has no interface neighbor there.

An interface neighbor announces extended next hop (its value where no
layer writes it) only on an IPv6 connection (bgp_connection_enhe_af_adv(),
bgpd/bgpd.h): over the derived IPv4 address of a /31 it announces none,
as an address neighbor. Which of a router's two neighbors on one address
talks to the other router is read at that router (holds()).
"""

import json

from lib.topogen import Topogen
from neighbor_lib import neighbor, session

R1_V4 = "10.0.0.0"
R2_V4 = "10.0.0.1"

# The last NOTIFICATIONs r2 receives (bgpd/bgp_debug.c, bgp_notify_subcode_str()).
CONFIG_CHANGE = "Cease/Other Configuration Change"
DECONFIGURED = "Cease/Peer De-configured"
ADMIN_SHUTDOWN = "Cease/Administrative Shutdown"

# r1's last reset of an interface neighbor whose address another neighbor holds
# (peer_down_str[], bgpd/bgp_fsm.c).
HELD = "Derived address held by another neighbor"


def start_two_links(request, others=(), r2_bgpd=("bgpd", "--model")):
    """r1 and r2 with bgpd --model, two links, each on frr-two-links.conf.
    others: more daemons of both ("bfdd"); r2_bgpd: r2's bgpd with its
    arguments, ("bgpd", "--model -p 1179") say, "bgpd" for a classic one."""
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        "frr-two-links.conf", extra_daemons=[("bgpd", "--model")] + list(others)
    )
    tgen.gears["r2"].load_frr_config(
        "frr-two-links.conf", extra_daemons=[r2_bgpd] + list(others)
    )
    tgen.start_router()
    return tgen


def link_local(router, ifname):
    """The IPv6 link-local address of router on ifname once it is no longer
    tentative, else None."""
    out = router.run("ip -6 -j addr show dev %s scope link" % ifname)
    for link in json.loads(out or "[]"):
        for addr in link.get("addr_info", []):
            if addr.get("family") == "inet6" and not addr.get("tentative"):
                return addr["local"]
    return None


def capability(router, name, cap):
    "The capability cap of router's neighbor name, None where it shows none."
    return neighbor(router, name).get("neighborCapabilities", {}).get(cap)


def talks(router, name, enhe):
    """A check: router's session to name is Established and extended next
    hop was received (enhe) or not. An interface neighbor sends it on an
    IPv6 connection only."""

    def check():
        got = neighbor(router, name)
        if got.get("bgpState") != "Established":
            return "%s: the session to %s is %s" % (
                router.name,
                name,
                got.get("bgpState"),
            )
        shown = capability(router, name, "extendedNexthop")
        received = shown in ("received", "advertisedAndReceived")
        if received != enhe:
            return "%s: extended next hop from %s: %s" % (router.name, name, shown)
        return None

    return check


def holds(router, iface, address, by_iface):
    """A check: of router's interface neighbor iface and its address
    neighbor address, whose address iface derives, the one by_iface names
    has the Established session and the other has none. One connection runs
    between the two addresses: this tells which of router's neighbors talks
    to the other router. A neighbor that is not there has no session
    (show bgp neighbors by an address finds an address neighbor only by
    its key: an interface neighbor shows under its interface)."""

    def check():
        has, other = (iface, address) if by_iface else (address, iface)
        state = neighbor(router, has).get("bgpState")
        if state != "Established":
            return "%s: the session of %s is %s" % (router.name, has, state)
        if neighbor(router, other).get("bgpState") == "Established":
            return "%s: %s is Established as well" % (router.name, other)
        return None

    return check


def told(router, name, before, reason, more=1):
    """A check: router's neighbor name received more NOTIFICATIONs since
    before (neighbor_lib.session()), the last one with reason."""

    def check():
        got = neighbor(router, name)
        now = session(router, name)
        if now["notes"] != before["notes"] + more:
            return "%s: %s NOTIFICATIONs from %s, %s were due" % (
                router.name,
                now["notes"],
                name,
                before["notes"] + more,
            )
        if more and got.get("lastNotificationReason") != reason:
            return "%s: the last NOTIFICATION from %s: %s" % (
                router.name,
                name,
                got.get("lastNotificationReason"),
            )
        return None

    return check


def back_up(router, name, before):
    "A check: router's session to name is Established on a connection after before."

    def check():
        got = neighbor(router, name)
        now = session(router, name)
        if got.get("bgpState") != "Established":
            return "%s: the session to %s is %s" % (
                router.name,
                name,
                got.get("bgpState"),
            )
        if now["connections"] <= before["connections"]:
            return "%s: the session to %s did not come up again: %s" % (
                router.name,
                name,
                now,
            )
        return None

    return check


def tcp_ext(router, name):
    """The counter name of the TcpExt line of router's kernel
    (/proc/net/netstat): TCPMD5Unexpected, TCPMD5Failure, TCPMinTTLDrop."""
    lines = router.cmd_raises("cat /proc/net/netstat").splitlines()
    for names, values in zip(lines[::2], lines[1::2]):
        if names.startswith("TcpExt:"):
            row = dict(zip(names.split()[1:], values.split()[1:]))
            return int(row[name])
    raise AssertionError("%s: no TcpExt line in /proc/net/netstat" % router.name)


def counter_grows(router, name, since, by=2):
    "A check: router's TcpExt counter name grew by by at least since the value since."

    def check():
        now = tcp_ext(router, name)
        if now >= since + by:
            return None
        return "%s: %s grew by %s since" % (router.name, name, now - since)

    return check


def setters_refused(router):
    """The lines of router's bgpd log in which a setter of the model
    refused (applied() and applied_code(), bgpd/bgp_model_neighbor.c:
    "BGP model: neighbor X: Y was not applied ...")."""
    log = router.run("cat %s/bgpd.log" % router.gearlogdir)
    return [
        line
        for line in log.splitlines()
        if "BGP model: neighbor " in line and " was not applied" in line
    ]


def waits_held(router, name, reason=True):
    """A check: router's interface neighbor name has no address and no
    session, as one whose derived address another neighbor holds. reason:
    its last reset says so, which holds for a neighbor that gave up an
    Established session to the address neighbor; one that never had a
    session shows the last cause of its making (an address family
    activated, say)."""

    def check():
        got = neighbor(router, name)
        if not got:
            return "%s has no neighbor %s" % (router.name, name)
        if got.get("bgpState") == "Established":
            return "%s: %s is Established" % (router.name, name)
        if got.get("bgpNeighborAddr") != "none" or (
            reason and got.get("lastResetDueTo") != HELD
        ):
            return "%s: %s has address %s, last reset %s" % (
                router.name,
                name,
                got.get("bgpNeighborAddr"),
                got.get("lastResetDueTo"),
            )
        return None

    return check
