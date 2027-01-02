#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Helpers of the tenant neighbor tests, on top
of tenant_lib: r1 runs bgpd --model with the base instance (AS 65001, r2 as
its neighbor at 192.0.2.2 on s1) and the tenant RED on the VRF red, which
the tests make: r1-eth1 (192.0.2.1/24, toward r3 on s2) and r1-eth2 (no
IPv4 address, toward r4 on s3) are in red, beside the dummy red-if
(10.0.1.1). r3 (AS 65003) is a CE of RED at 192.0.2.2, the
address r2 has in the default VRF; r4 (AS 65004) is a CE of RED
behind the interface neighbor r1-eth2. r3 announces NET3, r4 NET4.

A promise is read where it shows: at the CE (its session, the AS it talks
to, the NOTIFICATIONs it received, its routes), in r1's tables of red, in
r1's listeners (show bgp listeners) and in what r1 shows of its neighbors
(show bgp vrf red neighbors json).
"""

import os
import sys
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.mgmt_edit import edit_ok, vrf_xpath, edits_ok, typed_merge
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    delete_vrf,
    vrf_entry,
    make_vrf,
    neighbor,
    session,
    tenant_path,
    wait_for,
)

R1 = "192.0.2.1"
# r2's address in the default VRF and r3's in red
CE = "192.0.2.2"
RED_IF = "r1-eth2"
R4_IF = "r4-eth0"
BASE_AS = 65001
RED_ROUTER_ID = "10.0.1.1"

NET3 = "203.0.113.3/32"
NET4 = "203.0.113.4/32"

# The last NOTIFICATIONs a CE shows (bgp_notify_subcode_str(), bgpd/bgp_debug.c).
ADMIN_SHUTDOWN = "Cease/Administrative Shutdown"
DECONFIGURED = "Cease/Peer De-configured"

# r1's base instance with r2 as its neighbor, tried every second
INSTANCE = {
    "autonomous-system": BASE_AS,
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [{"address": CE, "remote-as": 65002}],
}


def red(**leaves):
    """The BGP of the tenant RED with leaves: no AS of its own (the base
    instance's, R1), its router-id, eBGP without policy, an administrative
    shutdown that stays one at the other end (no Hard Reset, RFC 8538), its
    NOTIFICATIONs in bgpd's log, connect-retry 1 s for its neighbors."""
    bgp = {
        "router-id": RED_ROUTER_ID,
        "ebgp-requires-policy": False,
        "send-hard-reset-on-administrative-reset": False,
        "log-neighbor-state-changes": True,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
    }
    bgp.update(leaves)
    return bgp


def commit_red(r1, **leaves):
    "Merge leaves into the BGP of RED (on the VRF red) and commit."
    edit_ok(r1, "merge", vrf_xpath("RED"), vrf_entry("RED", "red", red(**leaves)))


def commit_base(r1):
    "The base instance with r2 as its neighbor."
    edits_ok(r1, [typed_merge(r1, "default", {"frr-bgp:bgp": INSTANCE})])


def red_path(below=""):
    "The path of the BGP of RED, and of below it."
    return tenant_path("RED") + below


def ce3():
    "The entry of r3 as RED's neighbor."
    return {"address": CE, "remote-as": 65003}


def ce4():
    "The entry of r4, RED's interface neighbor on r1-eth2."
    return {"interface": RED_IF, "remote-as": "external"}


def start(request, switches):
    """Every router with bgpd --model (the others' BGP is the YANG section
    of their frr.conf), on the switches (name: routers)."""
    tgen = Topogen(switches, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    return tgen


def peer_merge(router, **leaves):
    "Merge leaves into the base instance of a CE or of r2 and commit."
    edits_ok(router, [typed_merge(router, "default", {"frr-bgp:bgp": leaves})])


def peer_remove(router, below):
    "Remove below of the base instance of a CE or of r2 and commit."
    edit_ok(router, "remove", BGP + below)


def make_red(r1, interfaces=("r1-eth1", "r1-eth2")):
    """The VRF red (table 10) with its dummy red-if, and interfaces in it:
    r1-eth1 gets 192.0.2.1/24 after it moved (an interface that changes
    its VRF goes down and up)."""
    make_vrf(r1, "red", 10, RED_ROUTER_ID)
    for name in interfaces:
        r1.cmd_raises("ip link set %s master red" % name)
        r1.cmd_raises("ip link set %s up" % name)
    if "r1-eth1" in interfaces:
        r1.cmd_raises("ip addr replace %s/24 dev r1-eth1" % R1)


def delete_red(r1):
    """The VRF red goes. r1-eth1 loses its address first: back in the
    default VRF, it would hold r1-eth0's subnet a second time."""
    r1.cmd_raises("ip addr flush dev r1-eth1")
    delete_vrf(r1, "red")


def vrf_neighbor(router, name, vrf="red"):
    """bgpd's answer about one neighbor of the VRF vrf, None where the show
    failed or did not show that neighbor."""
    out = router.vtysh_json("show bgp vrf %s neighbors %s json" % (vrf, name))
    if out is None:
        return None
    return out.get(name)


def vrf_established(router, name, vrf="red", up=True):
    "A check: router's neighbor name of the VRF vrf is (up) or is not Established."

    def check():
        got = vrf_neighbor(router, name, vrf)
        if got is None:
            return "%s: no answer about %s in %s" % (router.name, name, vrf)
        if (got.get("bgpState") == "Established") == up:
            return None
        return "%s: the session of %s in %s is %s" % (
            router.name,
            name,
            vrf,
            got.get("bgpState"),
        )

    return check


def talks_to(router, address, asn):
    """A check: router's session to address is Established and the other
    end speaks for AS asn."""

    def check():
        got = neighbor(router, address)
        if got is None:
            return "%s: no answer about the neighbor %s" % (router.name, address)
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


def not_established(router, address):
    "A check: router's session to address is down."

    def check():
        got = neighbor(router, address)
        if got is None:
            return "%s: no answer about the neighbor %s" % (router.name, address)
        if got.get("bgpState") != "Established":
            return None
        return "%s: the session to %s is still Established" % (router.name, address)

    return check


# r3 and r4 keep bgpd's default hold time (180 s) toward r1, a margin on top
HOLD_WAIT = 180 + 30


def lost_with_the_vrf(router, address, what):
    """Wait until router's session to address is down after r1's VRF red
    was deleted. The CE is told nothing: the kernel deletes the device
    before zebra tells bgpd, and the sockets of RED are bound to it, so the
    Cease of bgp_instance_down() (bgp_vrf_disable(), bgpd/bgp_main.c; one
    path for classic and model mode) cannot leave r1. A CE's KEEPALIVE
    reaches the default VRF, whose RST need not go back on the CE's link
    (r3's goes to r2: 192.0.2.2 is r2 there). The CE finds out by its hold
    timer at the latest, as with any peer whose path vanishes."""
    wait_for(not_established(router, address), what, count=HOLD_WAIT)


def told(router, address, before, reason, more=1):
    """A check: router's neighbor address received more NOTIFICATIONs since
    before (tenant_lib.session()), the last one with reason."""

    def check():
        got = neighbor(router, address)
        now = session(router, address)
        if got is None or now is None:
            return "%s: no answer about the neighbor %s" % (router.name, address)
        if now["notes"] != before["notes"] + more:
            return "%s: %s NOTIFICATIONs from %s, %s were due" % (
                router.name,
                now["notes"],
                address,
                before["notes"] + more,
            )
        if more and got.get("lastNotificationReason") != reason:
            return "%s: the last NOTIFICATION from %s: %s" % (
                router.name,
                address,
                got.get("lastNotificationReason"),
            )
        return None

    return check


def shut_down_with(router, address, before, text):
    """A check: router received one NOTIFICATION from address since before,
    an administrative shutdown with text (None: any), and is down."""
    told_once = told(router, address, before, ADMIN_SHUTDOWN)

    def check():
        got = neighbor(router, address)
        if got is None:
            return "%s: no answer about the neighbor %s" % (router.name, address)
        if got.get("bgpState") == "Established":
            return "%s: the session to %s is still Established" % (router.name, address)
        result = told_once()
        if result:
            return result
        if text is not None and got.get("lastShutdownDescription") != text:
            return "%s: the text was %r" % (
                router.name,
                got.get("lastShutdownDescription"),
            )
        return None

    return check


def back_up(router, address, before):
    "A check: router's session to address is Established on a connection after before."

    def check():
        got = neighbor(router, address)
        now = session(router, address)
        if got is None or now is None:
            return "%s: no answer about the neighbor %s" % (router.name, address)
        if got.get("bgpState") != "Established":
            return "%s: the session to %s is %s" % (
                router.name,
                address,
                got.get("bgpState"),
            )
        if now["connections"] <= before["connections"]:
            return "%s: the session to %s did not come up again: %s" % (
                router.name,
                address,
                now,
            )
        return None

    return check


def stays_down(router, address, seconds=5):
    """A check: router's session to address has not been Established at any
    call since the first one, and the first call is seconds ago. Each call
    reads the state once; run it until it answers None. A call that gets
    no answer about the neighbor, or one without its state, fails the
    check as an Established one does: it did not see the session down."""
    first = []

    def check():
        now = time.monotonic()
        if not first:
            first.append(now)
        got = neighbor(router, address)
        if got is None or got.get("bgpState", "Established") == "Established":
            first.append(None)
        if None in first:
            return "%s: the session to %s was Established or not shown" % (
                router.name,
                address,
            )
        if now - first[0] < seconds:
            return "%s: down for %.1f s of %s" % (router.name, now - first[0], seconds)
        return None

    return check


def routes(router, vrf=None):
    """The IPv4 unicast prefixes of router's BGP table, of the VRF vrf or
    the default one. None where the show printed no table."""
    command = "show bgp ipv4 unicast json"
    if vrf:
        command = "show bgp vrf %s ipv4 unicast json" % vrf
    out = router.vtysh_json(command)
    if out is None or "routes" not in out:
        return None
    return set(out["routes"])


def has_route(router, prefix, present=True, vrf=None):
    "A check: router's BGP table (of the VRF vrf, else the default one) has prefix or not."

    def check():
        got = routes(router, vrf)
        if got is None:
            return "%s: no table of %s" % (router.name, vrf or "the default VRF")
        if (prefix in got) == present:
            return None
        return "%s%s: %s %s in %s" % (
            router.name,
            " vrf %s" % vrf if vrf else "",
            prefix,
            "missing" if present else "present",
            sorted(got),
        )

    return check


def in_rib(router, prefix, vrf, present=True):
    "A check: router's zebra has a route to prefix in the VRF vrf, or none."

    def check():
        out = router.vtysh_json("show ip route vrf %s %s json" % (vrf, prefix))
        if out is None:
            return "%s: zebra did not answer for VRF %s" % (router.name, vrf)
        if (prefix in out) == present:
            return None
        return "%s: zebra's VRF %s %s %s" % (
            router.name,
            vrf,
            "lacks" if present else "has",
            prefix,
        )

    return check


def paths_of(router, prefix):
    """The AS paths of router's paths to prefix in its default VRF, None
    where the show did not answer."""
    out = router.vtysh_json("show bgp ipv4 unicast %s json" % prefix)
    if out is None:
        return None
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


def listens(router, vrf, want=True):
    """A check: router's bgpd has a listener of the VRF vrf (want) or none
    (show bgp listeners: the name of the VRF first, bgp_dump_listener_info())."""

    def check():
        out = router.vtysh_cmd("show bgp listeners")
        got = any(line.split()[:1] == [vrf] for line in out.splitlines())
        if got == want:
            return None
        return "%s: %s listener of %s:\n%s" % (
            router.name,
            "no" if want else "a",
            vrf,
            out,
        )

    return check


def away(router, name, want, vrf="red"):
    """A check: what router shows of the interfaces its neighbor name of
    the VRF vrf names and the VRF lacks ("interfacesNotInVrf", left out
    where none is missing): want, a dict by role, {} for none."""

    def check():
        peer = vrf_neighbor(router, name, vrf)
        if peer is None:
            return "%s: no answer about %s in %s" % (router.name, name, vrf)
        got = peer.get("interfacesNotInVrf", {})
        if got == want:
            return None
        return "%s: %s in %s names %s as not in the VRF, not %s" % (
            router.name,
            name,
            vrf,
            got,
            want,
        )

    return check


def log_length(router, daemon="bgpd"):
    "The length of daemon's log of router, to read what comes after."
    return len(router.run("cat %s/%s.log" % (router.gearlogdir, daemon)))


def log_since(router, at, daemon="bgpd"):
    "The lines of daemon's log of router from the length at on."
    return router.run("cat %s/%s.log" % (router.gearlogdir, daemon))[at:].splitlines()


def notifications_sent(lines, address):
    """The NOTIFICATIONs bgpd logged as sent to address in lines
    (bgp_notify_print(), bgpd/bgp_debug.c: with log-neighbor-state-changes)."""
    marker = "NOTIFICATION: sent to neighbor %s " % address
    return [line for line in lines if marker in line]
