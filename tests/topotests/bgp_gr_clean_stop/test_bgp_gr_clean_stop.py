#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd of a router with graceful restart ends and starts again, as an update of the
package does it: by SIGTERM, and by SIGKILL beside it. Neither its routes nor the
traffic through it take notice, and a neighbor that keeps its routes hears nothing.

    h1 --- r1 --- r2 --- h2      r1 restarts, r2 is its helper
            |
           r3                    has graceful restart off

IPv4 and IPv6 unicast: the routes of a neighbor, two aggregates of them, their copies
in the VRF leak, and in the VRF vpn the routes of a VRF of r2 by L3VPN. A real end takes
all of it: a stop without graceful restart, the end of an instance, and of the sessions.
zebra runs as by default, and with -K, which is for its own
restart and has to change nothing here.
"""

import json
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from clean_stop_lib import ENDS, Pings, stays
from lib import topotest
from lib.bgp_end_watch import Watch
from lib.common_config import start_router_daemons, stop_router_daemons
from lib.mgmt_edit import edit_ok, edits_input_ok, vrf_edits, vrf_xpath
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# seconds
START = 60
AWAY = 5
NETS = {
    "r1": ("10.1.0.0/24", "2001:db8:1::/64"),
    "r2": ("10.2.0.0/24", "2001:db8:2::/64"),
}
R3 = ("10.3.0.1/32", "2001:db8:3::1/128")
# what r1 has from bgpd, by the table of the kernel
KEPT = {
    "neighbors": ("main", NETS["r2"] + R3),
    "aggregates": ("main", ("10.2.0.0/15", "2001:db8:2::/47")),
    "leaked": ("1001", NETS["r2"] + R3),
    "l3vpn": ("1002", ("10.5.0.0/24", "2001:db8:5::/64")),
}
VRFS = {"r1": (("leak", 1001), ("vpn", 1002)), "r2": (("cust", 1001),)}
MODE = "/frr-bgp:bgp/all-instances/graceful-restart"
DEFAULTS = "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor-defaults"
LEAK = "/frr-vrf:vrf[name='leak']/frr-bgp:bgp"
FROM_DEFAULT = {"vpn-leaking": {"import-from-instance": [{"instance": "default"}]}}
LEAKING = {
    "frr-bgp:bgp": {
        "autonomous-system": 65001,
        "address-family": {"ipv4-unicast": FROM_DEFAULT, "ipv6-unicast": FROM_DEFAULT},
    }
}
H2 = ("10.2.0.2", "2001:db8:2::2")
NEIGHBORS = {"192.168.12.2", "fd00:12::2", "192.168.13.3", "fd00:13::3"}


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    for name, net, gw in (("h1", 1, "r1"), ("h2", 2, "r2")):
        tgen.add_host(name, "10.%d.0.2/24" % net, "via 10.%d.0.1" % net)
    r1, r2, r3, h1, h2 = (tgen.gears[name] for name in ("r1", "r2", "r3", "h1", "h2"))
    for name, ends in (
        ("s1", (r1, r2)),
        ("s2", (r1, r3)),
        ("s3", (r1, h1)),
        ("s4", (r2, h2)),
    ):
        switch = tgen.add_switch(name)
        for end in ends:
            switch.add_link(end)


@pytest.fixture(scope="module", params=("", "-K 60"), ids=("zebra", "zebra-K"))
def tgen(request):
    topo = Topogen(build_topo, request.module.__name__)
    topo.start_topology()
    for name, vrfs in VRFS.items():
        router = topo.gears[name]
        for vrf, table in vrfs:
            router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
            router.cmd_raises("ip link set %s up" % vrf)
        router.cmd_raises("sysctl -w net.mpls.platform_labels=100000")
        router.cmd_raises("sysctl -w net.mpls.conf.%s-eth0.input=1" % name)
    for router in topo.routers().values():
        router.load_frr_config(extra_daemons=[("zebra", request.param)])
    topo.start_router()
    for name, net in (("h1", 1), ("h2", 2)):
        host = topo.gears[name]
        host.cmd_raises(
            "ip -6 addr add 2001:db8:%d::2/64 dev %s-eth0 nodad" % (net, name)
        )
        host.cmd_raises("ip -6 route add default via 2001:db8:%d::1" % net)
    yield topo
    topo.stop_topology()


def _kernel(router, prefixes, table="main"):
    "Those of prefixes that a table of router's kernel has from BGP."
    have = set()
    for family in ("-4", "-6"):
        out = router.cmd_raises(
            "ip %s -j route show table %s proto bgp" % (family, table)
        ).strip()
        have |= {route["dst"] for route in json.loads(out or "[]")}
    # the kernel leaves out the length of a host route
    return [p for p in prefixes if p in have or p.rsplit("/", 1)[0] in have]


def _logged(router, *words):
    with open(os.path.join(router.gearlogdir, "bgpd.log")) as log:
        return [line.strip() for line in log if all(word in line for word in words)]


def _ready(tgen):
    r1, r2, r3 = (tgen.gears[name] for name in ("r1", "r2", "r3"))
    for what, (table, want) in KEPT.items():
        topotest.expect_within(
            lambda at=table, all_of=want: _kernel(r1, all_of, at),
            list(want),
            START,
            "r1: %s" % what,
        )
    for router, want in (
        (r2, NETS["r1"] + R3),
        (r3, NETS["r1"] + NETS["r2"]),
    ):
        topotest.expect_within(
            lambda at=router, all_of=want: _kernel(at, all_of),
            list(want),
            START,
            "%s: the routes" % router.name,
        )
    for target in H2:
        topotest.expect_within(
            lambda to=target: " 0% packet loss"
            in tgen.gears["h1"].cmd("ping -c 1 -W 1 %s" % to),
            True,
            START,
            "h1 reaches %s" % target,
        )

    def _over():
        "r1 is not in a restart any more, and r2 keeps nothing stale of it"
        stale = r2.vtysh_cmd(
            "show bgp ipv4 unicast %s json" % NETS["r1"][0], isjson=True
        )
        return [path.get("stale", False) for path in stale.get("paths", [])]

    topotest.expect_within(
        lambda: any(_over()), False, START, "r2 has the routes of r1 anew"
    )


def _r1():
    "What the kernel of r1 has from BGP."
    return {
        what: _kernel(get_topogen().gears["r1"], want, table)
        for what, (table, want) in KEPT.items()
    }


ALL = {what: list(want) for what, (_, want) in KEPT.items()}


@pytest.mark.parametrize("what", KEPT)
@pytest.mark.parametrize("end", ENDS, ids=("killed", "stopped"))
def test_routes_stay(tgen, end, what):
    "bgpd is away: the kernel of r1 keeps its routes, look after look."
    _ready(tgen)
    try:
        end(tgen, "r1", ["bgpd"])
        kept = stays(lambda: _r1()[what], ALL[what], AWAY)
    finally:
        start_router_daemons(tgen, "r1", ["bgpd"])
    assert kept == ALL[what]
    _ready(tgen)


@pytest.mark.parametrize("end", ENDS, ids=("killed", "stopped"))
def test_nobody_notices(tgen, end):
    "Nothing is lost, and r2, which keeps the routes of r1, hears nothing."
    _ready(tgen)
    r2 = tgen.gears["r2"]
    notified = len(_logged(r2, "NOTIFICATION"))
    withdrawn = len(_logged(r2, "withdrawn"))
    pings = Pings(tgen.gears["h1"], H2)
    try:
        end(tgen, "r1", ["bgpd"])
        kept = stays(lambda: _kernel(r2, NETS["r1"]), list(NETS["r1"]), AWAY)
        route = r2.vtysh_cmd(
            "show bgp ipv4 unicast %s json" % NETS["r1"][0], isjson=True
        )
    finally:
        start_router_daemons(tgen, "r1", ["bgpd"])
    _ready(tgen)
    lost = pings.stop()
    told = _logged(r2, "NOTIFICATION")[notified:] + _logged(r2, "withdrawn")[withdrawn:]
    assert kept == list(NETS["r1"]), "routes left the kernel of r2"
    assert [path.get("stale") for path in route["paths"]] == [True], route
    assert not told, "r2 heard of it"
    assert lost == [0, 0], "%s s of IPv4 and IPv6 lost" % lost


NOTHING = {what: [] for what in KEPT}


@pytest.mark.parametrize("end", ENDS, ids=("killed", "stopped"))
def test_gone_without_graceful_restart(tgen, end):
    "Graceful restart off: with bgpd goes all it told zebra."
    _ready(tgen)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", MODE + "/mode", {"frr-bgp:mode": "disable"})
    try:
        _ready(tgen)
        end(tgen, "r1", ["bgpd"])
        topotest.expect_within(_r1, NOTHING, AWAY, "r1 without its bgpd")
    finally:
        start_router_daemons(tgen, "r1", ["bgpd"])
        edit_ok(r1, "merge", MODE + "/mode", {"frr-bgp:mode": "restarter"})
    _ready(tgen)


def _sessions_up(router):
    "Whether each neighbor is up: a change of the mode has reset the sessions."
    out = router.vtysh_cmd("show bgp neighbors json", isjson=True)
    return {
        name for name, one in out.items() if one.get("bgpState") == "Established"
    } == NEIGHBORS


def _ends(router, how):
    "bgpd of router ends by itself: by a signal, or since its mgmtd is gone."
    bgpd = dict(router.net.listDaemons())["bgpd"]
    if how == "mgmtd":
        router.net.killRouterDaemons(["mgmtd"])
    else:
        assert bgpd.signal(getattr(signal, how)), "bgpd ended before"
    assert bgpd.wait(START), "bgpd did not end within %d s" % START
    router.net.daemonsEndedByTest(["bgpd"])


@pytest.mark.parametrize(
    "how, mode",
    [("SIGTERM", mode) for mode in ("disable", "helper", None, "restarter")]
    + [("SIGINT", None), ("mgmtd", None)],
)
def test_the_neighbors_hear_first(tgen, how, mode):
    """Each neighbor hears of the end before the first route leaves the kernel, whatever
    ends bgpd: until then it sends its traffic here. One that keeps the routes gets no
    NOTIFICATION, its connection ends. In the helper mode, the default, no neighbor does,
    and zebra keeps nothing."""
    _ready(tgen)
    r1 = tgen.gears["r1"]
    path = MODE + "/mode"
    if mode:
        edit_ok(r1, "merge", path, {"frr-bgp:mode": mode})
    else:
        edit_ok(r1, "remove", path)
    keeps = mode == "restarter"
    try:
        _ready(tgen)
        topotest.expect_within(
            lambda: _sessions_up(r1), True, START, "r1 has every session"
        )
        watch = Watch(r1)
        _ends(r1, how)
        if keeps:
            assert stays(_r1, ALL, 2) == ALL
        else:
            topotest.expect_within(_r1, NOTHING, AWAY, "r1 without its bgpd")
        told, gone = watch.stop()
    finally:
        # a new mgmtd has the mode of the file
        start_router_daemons(
            tgen, "r1", ["mgmtd", "bgpd"] if how == "mgmtd" else ["bgpd"]
        )
        if how != "mgmtd":
            edit_ok(r1, "merge", path, {"frr-bgp:mode": "restarter"})
    assert set(told) == NEIGHBORS and bool(gone) != keeps
    if gone:
        before = gone - max(told.values())
        logger.info("the first route goes %.4f s behind the last neighbor", before)
        assert before > 0, "told %s, the first route gone %s" % (told, gone)
    _ready(tgen)


# enough that bgpd takes its time to end their instances, in front of the default one
TENANTS = 500


def test_the_neighbors_hear_first_with_many_tenants(tgen):
    """The instances of the tenants go before the default one, which has the neighbors.
    zebra needs no time for them, it has no route there."""
    _ready(tgen)
    r1 = tgen.gears["r1"]
    tenants = [
        {
            "name": "tenant%d" % i,
            "type": "tenant",
            "frr-bgp:bgp": {"autonomous-system": 65001},
        }
        for i in range(TENANTS)
    ]
    edit_ok(r1, "remove", MODE + "/mode")
    edits_input_ok(r1, vrf_edits("merge", {"frr-vrf:vrf": tenants}))
    try:
        _ready(tgen)
        topotest.expect_within(
            lambda: _sessions_up(r1), True, START, "r1 has every session"
        )
        watch = Watch(r1)
        _ends(r1, "SIGTERM")
        topotest.expect_within(_r1, NOTHING, AWAY, "r1 without its bgpd")
        told, gone = watch.stop()
    finally:
        start_router_daemons(tgen, "r1", ["bgpd"])
        edits_input_ok(
            r1, [("remove", vrf_xpath(one["name"]), None) for one in tenants]
        )
        edit_ok(r1, "merge", MODE + "/mode", {"frr-bgp:mode": "restarter"})
    before = gone - max(told.values())
    logger.info("the first route goes %.4f s behind the last neighbor", before)
    assert set(told) == NEIGHBORS and before > 0, "told %s, gone %s" % (told, gone)
    _ready(tgen)


def test_the_end_of_an_instance_is_real(tgen):
    "The instance of a VRF is deleted: its routes go, and stay away behind a stop."
    _ready(tgen)
    r1 = tgen.gears["r1"]
    want = dict(ALL, leaked=[])
    edit_ok(r1, "delete", LEAK)
    try:
        topotest.expect_within(_r1, want, AWAY, "r1 without the instance")
        stop_router_daemons(tgen, "r1", ["bgpd"])
        assert _r1() == want
    finally:
        start_router_daemons(tgen, "r1", ["bgpd"])
        edit_ok(r1, "merge", LEAK, LEAKING)
    _ready(tgen)


def test_the_end_of_the_sessions_is_real(tgen):
    "The sessions are shut down: the routes go on both sides, and stay away."
    _ready(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    leaf = DEFAULTS + "/admin-state"
    edit_ok(r1, "merge", leaf, {"frr-bgp:admin-state": "disable"})
    try:
        topotest.expect_within(_r1, NOTHING, AWAY, "r1 without sessions")
        topotest.expect_within(
            lambda: _kernel(r2, NETS["r1"]), [], AWAY, "r2 without r1"
        )
        stop_router_daemons(tgen, "r1", ["bgpd"])
        assert _r1() == NOTHING
    finally:
        start_router_daemons(tgen, "r1", ["bgpd"])
        edit_ok(r1, "merge", leaf, {"frr-bgp:admin-state": "enable"})
    _ready(tgen)
