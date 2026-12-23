#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The type 5 routes of a tenant over a restart of r1's bgpd, while a selection
waits.

The routers are those of sources_lib.py. Zebra and the peers stay up.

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
    type5_prefixes,
    withdraw,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

RD = "10.0.0.1:%d"
BGP = "/frr-bgp:bgp"
# the longest that r1 delays a selection: longer than a case
DELAY = 600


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


def r2_ends_rib(tgen, ends):
    "r2 sends End-of-RIB, at once if it held it back, or holds it back."
    leaves = {"send-end-of-rib": ends}
    bgp(tgen.gears["r2"], "default", graceful_restart=leaves)


@pytest.fixture
def delay(tgen):
    "r1's EVPN instance has an update-delay, for one case."
    r1 = tgen.gears["r1"]
    leaves = {"restart-time": 5}
    bgp(r1, "default", update_delay={"maximum-delay": DELAY}, graceful_restart=leaves)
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
