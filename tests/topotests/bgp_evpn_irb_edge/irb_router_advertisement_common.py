#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Topology, fixtures and helpers of the
test_irb_router_advertisement_*.py modules.

IPv6 router advertisements of an IRB (irb/router-advertisement) with an
anycast set as their source.

VNI 100 is dual-stack on both leaves: vlan100 carries the leaf's unique
MAC and addresses, the IPv4 part of anycast set gw lives on gw100
(00:00:5e:00:01:01) and its IPv6 part on gw100v6 (00:00:5e:00:02:01,
link-local fe80::1, no autoconfigured link-local). Both leaves send the
set's router advertisements from gw100v6, so h1 behind leaf1 has one
default router, fe80::1 at the shared MAC, whichever leaf sends.

Advertisements are told apart by where they are captured: on h1's port as
h1 sees them, on leaf1's underlay port inside VXLAN, where the outer
source address names the leaf.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    LEAF_LO,
    LEAVES,
    ROOT,
    VLL,
    VMAC6,
    add_macvlan,
    addr,
    base_dataplane,
    check_vteps,
    edit_ok,
    keep_bgp,
    edit_refused,
    expect,
    host_ports,
    local_fdb,
    mode2_devices,
    services,
    start,
    unique_ip,
    unique_ip6,
    vip,
    vip6,
    vpls,
)
from irb_ra_common import (
    check_routers,
    INFINITE,
    PRF,
    Capture,
    check_ra_oper,
    check_ra_sent,
    check_ra_sent_to_all,
    check_no_repeats,
    check_paced,
    content,
    ra_oper,
    ra_sent,
    ra_sent_to_all,
    stop_zebra,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX6 = "2001:db8:100::/64"
H1DEV = "h1-eth0"
# the shortest intervals the model takes: an advertisement every 3 to 4 s
FAST = {"max-interval": 4, "min-interval": 3}
ROUTER = {VLL: VMAC6}


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    addr(leaf, "vlan100", unique_ip6(leaf.name, 100) + "/64")
    add_macvlan(leaf, "gw100v6", "vlan100", VMAC6)
    addr(leaf, "gw100v6", VLL + "/64")
    addr(leaf, "gw100v6", vip6(100) + "/128")
    local_fdb(leaf, VMAC6, 100)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    host_ports(leaf)


def irb(leaf, ra=None, router_flag="enable", unique_ll=None):
    node = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {
            "ipv4": {"address": [unique_ip(leaf, 100) + "/24"]},
            "ipv6": {"address": [unique_ip6(leaf, 100) + "/64"]},
        },
        "anycast": [
            {
                "name": "gw",
                "ipv4": [vip(100)],
                "ipv6": {"link-local": VLL, "address": [vip6(100)]},
            }
        ],
    }
    if router_flag:
        node["advertise-router-flag"] = router_flag
    if unique_ll:
        node["unique"]["ipv6"]["link-local"] = unique_ll
    if ra is not None:
        node["router-advertisement"] = ra
    return node


def ra_services(leaf, ra, **kwargs):
    """The leaf's whole frr-services configuration with ra on bd100's IRB.
    bd200 stays declared without an IRB: VNI 200 is on vxlan0 and stays a
    bridge domain of the fabric."""
    return services(vpls(100, irb(leaf.name, ra, **kwargs)), vpls(200))


def apply(leaf, ra, **kwargs):
    """Make ra the IRB's whole router-advertisement container (None: none)
    in one commit: leaves that ra lacks are unset after it."""
    edit_ok(
        leaf,
        "replace",
        ROOT,
        keep_bgp(leaf, ra_services(leaf, ra, **kwargs)),
    )


def refused(leaf, ra, message, **kwargs):
    "A commit of ra is refused with message and changes nothing."
    edit_refused(
        leaf,
        "replace",
        ROOT,
        keep_bgp(leaf, ra_services(leaf, ra, **kwargs)),
        message,
        ROOT,
    )


def ping6(host, target):
    out = host.run("ping -6 -c 1 -W 1 %s" % target)
    return None if " 0% packet loss" in out else out


def wait_sent(leaf, more):
    "Wait until the leaf sent more further advertisements, of any kind."
    expect(check_ra_sent, leaf, 100, ra_sent(leaf, 100) + more, count=60)


def wait_sent_to_all(leaf, more):
    "Wait until the leaf sent more further advertisements to all nodes."
    expect(check_ra_sent_to_all, leaf, 100, ra_sent_to_all(leaf, 100) + more, count=60)


def by_leaf(ras, name):
    "The advertisements of an underlay capture that leaf name sent."
    return [r for r in ras if r["outer"] == LEAF_LO[name]]


def nothing_owed(tgen):
    "Both leaves send, and told hosts all they are to drop."
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            100,
            "sending",
            pending_withdrawals=0,
            count=40,
        )


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane)
    h1 = tgen.gears["h1"]
    h1.cmd_raises("sysctl -w net.ipv6.conf.%s.accept_ra=2" % H1DEV)
    h1.cmd_raises("sysctl -w net.ipv6.conf.%s.autoconf=1" % H1DEV)
    h1.cmd_raises("sysctl -w net.ipv6.conf.%s.accept_ra_rt_info_max_plen=64" % H1DEV)


def teardown_module(_mod):
    get_topogen().stop_topology()


def setup_module_sending(mod):
    """setup_module(), and both leaves send the anycast set's router
    advertisements (FAST) and h1 has the router: the state that
    test_one_router_from_the_anycast_set leaves and the tests after it
    start from. A module of such tests uses this as its setup_module."""
    setup_module(mod)
    tgen = get_topogen()
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    for name in LEAVES:
        expect(check_ra_oper, tgen.gears[name], 100, "sending", oper_device="gw100v6")
    expect(check_routers, tgen.gears["h1"], H1DEV, ROUTER, count=40)


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


FULL = {
    "max-interval": 4,
    "min-interval": 3,
    "router-lifetime": 100,
    "router-preference": "high",
    "current-hop-limit": 60,
    "reachable-time": 5000,
    "retransmit-time": 2000,
    "mtu": 1400,
    "managed-configuration": "enable",
    "other-configuration": "enable",
    "prefix": [
        {"prefix": PREFIX6, "autonomous": "disable"},
        {
            "prefix": "2001:db8:1::/64",
            "on-link": "disable",
            "valid-lifetime": "infinite",
            "preferred-lifetime": 3600,
        },
        {"prefix": "2001:db8:2::/64", "valid-lifetime": 0, "preferred-lifetime": 0},
    ],
    "route": [
        {"prefix": "2001:db8:f00::/48", "preference": "low", "lifetime": 300},
        {"prefix": "2001:db8:f01::/64"},
        {"prefix": "2001:db8:f02::/80", "preference": "high", "lifetime": "infinite"},
    ],
    "dns": {
        "server": ["2001:db8::53", "2001:db8::54"],
        "search-domain": ["example.com", "lab.example.org"],
        "lifetime": 600,
    },
}

FULL_WIRE = {
    "type": "ra",
    "smac": VMAC6,
    "src": VLL,
    "hop": 60,
    "M": 1,
    "O": 1,
    "prf": PRF["high"],
    "lifetime": 100,
    "reachable": 5000,
    "retrans": 2000,
    "slla": VMAC6,
    "mtu": 1400,
    # sorted by prefix: the list entry replaced the automatic one
    "prefixes": [
        ("2001:db8:1::/64", 0, 1, INFINITE, 3600),
        ("2001:db8:2::/64", 1, 1, 0, 0),
        (PREFIX6, 1, 0, 2592000, 604800),
    ],
    # sorted as the test sorts them
    "routes": [
        ("2001:db8:f00::/48", PRF["low"], 300),
        ("2001:db8:f01::/64", PRF["medium"], 12),
        ("2001:db8:f02::/80", PRF["high"], INFINITE),
    ],
    "rdnss": [(600, "2001:db8::53"), (600, "2001:db8::54")],
    "dnssl": [(600, "example.com"), (600, "lab.example.org")],
}


def captured_content(tgen):
    """What each leaf sends now, once it is steady: of five further
    advertisements per leaf the last two, which must be equal. What the
    last commit took out is withdrawn first."""
    leaf1 = tgen.gears["leaf1"]
    nothing_owed(tgen)
    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 5)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    seen = {}
    for name in LEAVES:
        mine = [content(r) for r in by_leaf(ras, name)]
        assert len(mine) >= 2 and mine[-1] == mine[-2], (name, mine)
        seen[name] = mine[-1]
    return seen


def no_departure(ras):
    "No captured advertisement tells the hosts that the router is gone."
    gone = [r for r in ras if r["lifetime"] == 0]
    assert not gone, gone


NONE_LOG = "vpls bd100: router-advertisement announces a default router"


def none_logged(leaf):
    "How often zebra logged the send-none warning for bd100."
    log = leaf.run("cat %s/zebra.log" % leaf.gearlogdir)
    return log.count(NONE_LOG)


def check_none_warning(leaf, on):
    "irb/router-advertisement/warning of bd100 has no-arp-nd-community exactly when on."
    have = ra_oper(leaf, 100).get("warning")
    want = ["no-arp-nd-community"] if on else None
    if have != want:
        return "%s bd100 router-advertisement warning: %s, expected %s" % (
            leaf.name,
            have,
            want,
        )
    return None


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
