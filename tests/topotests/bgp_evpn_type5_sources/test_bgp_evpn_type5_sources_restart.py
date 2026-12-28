#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The type 5 routes of a tenant over a restart of r1's bgpd, while a selection
waits.

The routers are those of sources_lib.py. Zebra and the peers stay up.

With graceful restart r1 defers the selection of a prefix until each neighbor
of the instance has sent End-of-RIB. The tenant's neighbor c2 stays away, so
the tenant waits. The link to r2 is down until r1 has the routes of c1. Then r1
sends r2 the type 5 routes it has. Its End-of-RIB for L2VPN EVPN waits for the
tenant, so r2 keeps what r1 has not sent again. A route of c1 in gateway mode
does not hang on the selection of the tenant: r1 sends it at once, and it goes
at once when c1 withdraws it. In best path mode there is no route before the
selection: r2 keeps the one it has, also when c1 withdraws it, until the wait
ends. Then r1 sends what is left, and after it the End-of-RIB.

With update-delay in the EVPN instance the selection of the EVPN table stands
still, so a type 5 route that was withdrawn stays in the table until r2 sends
End-of-RIB. In that time the RD of the tenant changes twice, and a source goes.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, vrf_xpath
from sources_lib import (
    BEST,
    FAMILIES,
    GATEWAY,
    TENANT,
    announce,
    block,
    daemons_run,
    exported,
    poll,
    record_is_right,
    route_key,
    routers,
    set_mode,
    set_rd,
    show,
    source_is_gone,
    tenant_paths,
    type5,
    type5_prefixes,
    withdraw,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

RD = "10.0.0.1:%d"
BGP = "/frr-bgp:bgp"
# the longest that r1 defers or delays a selection: longer than a case
DEFER = 600


@pytest.fixture(scope="module")
def tgen(request):
    """The routers, once the neighbors of r1 say no more that they have
    restarted themselves: r1 waits for the End-of-RIB of no neighbor that does."""
    for tgen in routers(request.module.__name__):
        for name in ("r2", "c1", "c2"):
            startup_ends(tgen.gears[name])
        yield tgen


def startup_ends(router):
    """The startup window of router's instance begins again, with the
    restart-time of its frr.conf, and ends."""
    path = os.path.join(router.gearlogdir, "bgpd.log")
    router.vtysh_cmd("debug bgp graceful-restart")
    bgp(router, "default", admin_state="disable")
    start_of_window = os.path.getsize(path)
    bgp(router, "default", admin_state="enable")

    def ended():
        with open(path, encoding="utf-8", errors="replace") as log:
            log.seek(start_of_window)
            return "VRF default: Startup timer expired" in log.read()

    poll(ended, True, "%s: the end of its startup window" % router.name)


@pytest.fixture(autouse=True)
def daemons_and_record(request, tgen):
    "Every daemon runs before a case, the record of copies is right after it."
    daemons_run(tgen)
    yield
    record_is_right(tgen, request.node.name)


@pytest.fixture(params=[BEST, GATEWAY])
def mode(request, tgen):
    "The mode of both families for one case."
    for family in FAMILIES:
        set_mode(tgen, family, request.param)
    return request.param


def bgp(router, vrf, **leaves):
    "Merge leaves into the BGP instance of vrf at router."
    entry = {name.replace("_", "-"): value for name, value in leaves.items()}
    edit_ok(
        router,
        "merge",
        vrf_xpath(vrf),
        {"frr-vrf:vrf": [{"name": vrf, "frr-bgp:bgp": entry}]},
    )


def neighbor(router, vrf, address):
    "The session of router to address in vrf."
    text = "" if vrf == "default" else "vrf %s " % vrf
    return show(router, "show bgp %sneighbors %s" % (text, address)).get(address, {})


def established(router, vrf, address):
    return neighbor(router, vrf, address).get("bgpState") == "Established"


def restart(tgen):
    "r1's bgpd ends without a goodbye and starts again."
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    for name, address in (("r2", "10.0.0.1"), ("c1", "10.0.1.1")):
        poll(
            lambda: established(tgen.gears[name], "default", address),
            False,
            "%s: its session to r1 is up without r1's bgpd" % name,
        )
    r2_is_cut_off(tgen, True)


def start(tgen):
    "r1's bgpd starts, its session to c1 comes up. r2 is cut off."
    r1 = tgen.gears["r1"]
    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "r1: starting bgpd: %s" % error
    comes_up(r1, TENANT, "10.0.1.0")


def comes_up(r1, vrf, address):
    "The session of r1 to address, a neighbor that did not restart itself."
    poll(
        lambda: established(r1, vrf, address),
        True,
        "r1: the session to %s after the restart" % address,
        count=180,
    )
    capabilities = neighbor(r1, vrf, address).get("neighborCapabilities", {})
    assert not capabilities.get("rBitReceived"), (
        "r1: %s says that it has restarted itself" % address
    )


def r2_is_cut_off(tgen, cut_off):
    """The link of the EVPN instance of r1 to r2. r2's end of it stays up, else r2
    would give up the routes it keeps of r1."""
    state = "down" if cut_off else "up"
    tgen.gears["r1"].cmd_raises("ip link set r1-eth2 %s" % state)


def deferred(tgen, prefix):
    "Whether r1 has one route of prefix in the tenant and defers its selection."
    return [bool(path.get("selectDefered")) for path in tenant_paths(tgen, prefix)]


def restartable(entry):
    """The families that the neighbor restarts gracefully, of a session that is up.
    Whether it preserved them is another matter: at its first start it did not, since
    zebra had nothing to keep."""
    families = entry.get("neighborCapabilities", {}).get("addressFamiliesByPeer")
    if entry.get("bgpState") != "Established" or not isinstance(families, dict):
        return []
    return sorted(families)


@pytest.fixture
def graceful(tgen):
    "r1 restarts gracefully, for one case. The sessions come up again with it."
    r1 = tgen.gears["r1"]
    for vrf in ("default", TENANT):
        leaves = {
            "mode": "restarter",
            "select-defer-time": DEFER,
            "preserve-forwarding-state": True,
        }
        bgp(r1, vrf, graceful_restart=leaves)
    for vrf in ("default", TENANT):
        r1.vtysh_cmd("clear bgp vrf %s *" % vrf)
    families = {"r2": ["l2VpnEvpn"], "c1": ["ipv4Unicast", "ipv6Unicast"]}
    for name, address in (("r2", "10.0.0.1"), ("c1", "10.0.1.1"), ("c2", "10.0.2.1")):
        poll(
            lambda: restartable(neighbor(tgen.gears[name], "default", address)),
            families.get(name, families["c1"]),
            "%s: the families whose routes it keeps over a restart of r1" % name,
            count=120,
        )
    yield
    c2_is_there(tgen, True)
    r2_is_cut_off(tgen, False)
    for vrf in ("default", TENANT):
        edit_ok(r1, "remove", vrf_xpath(vrf, BGP + "/graceful-restart"))


def c2_is_there(tgen, there):
    state = "enable" if there else "disable"
    peer = {"address": "10.0.2.1", "admin-state": state}
    bgp(tgen.gears["c2"], "default", neighbor=[peer])


def r2_ends_rib(tgen, ends):
    "r2 sends End-of-RIB, at once if it held it back, or holds it back."
    leaves = {"send-end-of-rib": ends}
    bgp(tgen.gears["r2"], "default", graceful_restart=leaves)


def rib_ended(router):
    "Whether router has the End-of-RIB of r1 for L2VPN EVPN."
    entry = neighbor(router, "default", "10.0.0.1")
    received = entry.get("gracefulRestartInfo", {}).get("endOfRibRecv", {})
    return received.get("l2VpnEvpn", False)


def stale(router):
    "The type 5 routes that router keeps of a peer that restarts."
    return [
        key
        for routes in type5_prefixes(router, stale=True).values()
        for key, number in routes.items()
        if number
    ]


def test_graceful_restart(tgen, mode, graceful):
    "The tenant defers its selection for longer than L2VPN EVPN."
    r1, r2, c1 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["c1"]
    blocks = [block(family)[1:] for family in FAMILIES]
    prefixes = [prefix for pair in blocks for prefix in pair]
    for prefix in prefixes:
        announce(c1, prefix)
        exported(tgen, prefix)

    def routes_of(router):
        return {prefix: len(type5(router, prefix)) for prefix in prefixes}

    def kept_of(router):
        "The routes that the restarted r1 has not sent again."
        kept = stale(router)
        return {prefix: route_key(prefix) in kept for prefix in prefixes}

    restart(tgen)
    c2_is_there(tgen, False)
    start(tgen)
    for prefix in prefixes:
        poll(
            lambda: deferred(tgen, prefix),
            [True],
            "r1: whether the selection of %s waits" % prefix,
        )
    before = dict.fromkeys(prefixes, 1 if mode == GATEWAY else 0)
    poll(lambda: routes_of(r1), before, "r1: the type 5 routes while the tenant waits")
    kept = kept_of(r2)
    assert kept == dict.fromkeys(prefixes, True), "r2: what it keeps: %s" % kept
    r2_is_cut_off(tgen, False)
    comes_up(r1, "default", "10.0.0.2")
    poll(
        lambda: kept_of(r2),
        dict.fromkeys(prefixes, mode != GATEWAY),
        "r2: what r1 has not sent again while its tenant waits",
    )

    left = dict(before)
    for _, goes in blocks:
        withdraw(c1, goes)
        poll(
            lambda: [path.get("removed") for path in tenant_paths(tgen, goes)],
            [True],
            "r1: whether %s, whose selection waits, is withdrawn" % goes,
        )
        left[goes] = 0
    at_r2 = left if mode == GATEWAY else dict.fromkeys(prefixes, 1)
    for router, routes in ((r1, left), (r2, at_r2)):
        topotest.expect_within(
            lambda: routes_of(router),
            routes,
            10,
            "%s: the type 5 routes, two sources went" % router.name,
        )
    assert not rib_ended(r2), "r2: r1 sent End-of-RIB, its tenant waits"
    for stays, _ in blocks:
        assert deferred(tgen, stays) == [True], "r1: the tenant waits no more"

    c2_is_there(tgen, True)
    poll(
        lambda: rib_ended(r2),
        True,
        "r2: whether it has the End-of-RIB of r1, c2 is back",
        count=120,
    )
    found = {stays: len(type5(r2, stays)) for stays, _ in blocks}
    assert found == {stays: 1 for stays, _ in blocks}, (
        "r2: the type 5 routes after the End-of-RIB of r1: %s" % found
    )
    for family, (stays, goes) in zip(FAMILIES, blocks):
        poll(
            lambda: deferred(tgen, stays),
            [False],
            "r1: whether the selection of %s waits, c2 is back" % stays,
            count=120,
        )
        exported(tgen, stays)
        for router in (r1, r2):
            poll(
                lambda: len(type5(router, goes)),
                0,
                "%s: the type 5 routes of %s, withdrawn" % (router.name, goes),
            )
            poll(
                lambda: len(type5(router, family.base)),
                2 if mode == GATEWAY and router is r1 else 1,
                "%s: the type 5 routes of %s" % (router.name, family.base),
            )


@pytest.fixture
def delay(tgen):
    "r1's EVPN instance has an update-delay, for one case."
    r1 = tgen.gears["r1"]
    leaves = {"restart-time": 5}
    bgp(r1, "default", update_delay={"maximum-delay": DEFER}, graceful_restart=leaves)
    yield
    r2_is_cut_off(tgen, False)
    r2_ends_rib(tgen, True)
    edit_ok(r1, "remove", vrf_xpath("default", BGP + "/graceful-restart"))
    set_rd(r1, 1)
    edit_ok(r1, "remove", vrf_xpath("default", BGP + "/update-delay"))


def in_delay(router):
    "Whether router's default instance is in its update-delay."
    found = show(router, "show bgp summary")
    return [
        name for name, family in found.items() if family.get("updateDelayInProgress")
    ] == ["l2VpnEvpn"]


@pytest.mark.parametrize("numbers", [(2, 3), (2, 1)], ids=["third-rd", "and-back"])
def test_rd_changes_twice_while_the_table_waits(tgen, mode, delay, numbers):
    """The RD changes twice before the EVPN table selects again, then a source
    goes: one route of each source that is left, under the last RD."""
    r1, r2, c1 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["c1"]
    prefixes = {family: block(family)[1:] for family in FAMILIES}
    for stays, goes in prefixes.values():
        for prefix in (stays, goes):
            announce(c1, prefix)
            exported(tgen, prefix)
    before = type5_prefixes(r1)[RD % 1]
    r2_ends_rib(tgen, False)
    restart(tgen)
    start(tgen)
    # there is no update-delay in the startup window
    startup_ends(r1)
    r2_is_cut_off(tgen, False)
    comes_up(r1, "default", "10.0.0.2")
    poll(
        lambda: type5_prefixes(r1).get(RD % 1),
        before,
        "r1: the type 5 routes after the restart",
        count=60,
    )
    assert in_delay(r1), "r1: the EVPN table does not wait"
    for number in numbers:
        set_rd(r1, number)
    for _, goes in prefixes.values():
        withdraw(c1, goes)
        source_is_gone(tgen, goes)
        del before[route_key(goes)]
    record_is_right(tgen, "while the EVPN table waits")
    assert in_delay(r1), "r1: the EVPN table waits no more"
    r2_ends_rib(tgen, True)
    poll(lambda: in_delay(r1), False, "r1: the EVPN table waits")
    # r1 sends one route of a prefix, whatever number it has
    for router, routes in ((r1, before), (r2, dict.fromkeys(before, 1))):
        poll(
            lambda: type5_prefixes(router),
            {RD % numbers[-1]: routes},
            "%s: the type 5 routes by RD" % router.name,
        )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
