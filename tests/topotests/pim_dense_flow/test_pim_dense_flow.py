#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_pim_dense_flow.py
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
One dense flow from its source to a member, for IPv4 and IPv6, while the source
pauses, the member goes and comes back, and the group turns sparse and dense.

    h1 ---- r1 ---- r2 ---- r3 ---- h3
                     |
                     +----- r4 ---- h4

h1 sends, h3 is the member and h4 is none. The periods are short: a Prune is in
force for 70 seconds, and a flow without packets is there for 40.
"""

import os
import sys
import functools

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.pim import McastTesterHelper
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.pimd, pytest.mark.pim6d, pytest.mark.ospfd]

app_helper = McastTesterHelper()

KEEP_ALIVE = 40
HOLD = 70

FAMILIES = {
    "ipv4": {
        "ip": "ip",
        "router": "router pim",
        "source": "10.0.1.100",
        "rp": "10.254.0.2",
        "net": "10.0.1.0/24",
        "group": "239.1.1.{}",
        "range": "239.1.1.{}/32",
    },
    "ipv6": {
        "ip": "ipv6",
        "router": "router pim6",
        "source": "2001:db8:1::100",
        "rp": "2001:db8:ffff::2",
        "net": "2001:db8:1::/64",
        "group": "ff05::1:{}",
        "range": "ff05::1:{}/128",
    },
}


def build_topo(tgen):
    "Routers and hosts as in the picture"
    for router in ("r1", "r2", "r3", "r4"):
        tgen.add_router(router)
    for one, other in (
        ("r1-eth1", "r2-eth0"),
        ("r2-eth1", "r3-eth0"),
        ("r2-eth2", "r4-eth0"),
    ):
        tgen.add_link(tgen.gears[one[:2]], tgen.gears[other[:2]], one, other)
    for host, router, net in (
        ("h1", "r1-eth0", 1),
        ("h3", "r3-eth1", 3),
        ("h4", "r4-eth1", 4),
    ):
        tgen.add_host(host, "10.0.{}.100/24".format(net), "via 10.0.{}.1".format(net))
        tgen.add_link(tgen.gears[host], tgen.gears[router[:2]], host + "-eth0", router)


def setup_module(mod):
    "Start the routers, and give the hosts their second address"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for host, net in (("h1", 1), ("h3", 3), ("h4", 4)):
        tgen.gears[host].cmd(
            "ip -6 addr add 2001:db8:{0}::100/64 dev {1}-eth0 nodad".format(net, host)
        )
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    app_helper.init(tgen)


def teardown_module(_mod):
    "Stop the hosts and the routers"
    app_helper.cleanup()
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    "Nothing to ask when a router is gone"
    if get_topogen().routers_have_failure():
        pytest.skip("skipped because of a router(s) failure")


def expect(what, function, seconds):
    "The function returns None within the seconds."
    _, result = topotest.run_and_expect(function, None, count=seconds, wait=1)
    assert result is None, "{}: {}".format(what, result)


def lasts(what, function, seconds):
    "The function returns None for as long as that."
    result = None

    def ended():
        nonlocal result
        result = function()
        return result is not None

    topotest.run_and_expect(ended, True, count=seconds, wait=1)
    assert result is None, "{}: {}".format(what, result)


def configure(family, *lines):
    "The lines go below router pim of each router"
    for router in get_topogen().routers().values():
        router.vtysh_cmd("\n".join(("configure", family["router"]) + lines))


def flow_of(family, router, group):
    "The entry of show ip mroute, empty when there is none"
    show = "show {} mroute {} json".format(family["ip"], group)
    found = get_topogen().gears[router].vtysh_cmd(show, isjson=True)
    return found.get(group, {}).get(family["source"], {})


def outputs(family, router, group):
    "The interfaces that the flow goes out of, without the register interface"
    oil = flow_of(family, router, group).get("oil", {})
    return sorted(oif for oif in oil if not oif.startswith("pim"))


def goes_out_of(family, group, wanted):
    """
    None while the flow goes out of those interfaces alone, for each router. One
    that forwards to nobody may have forgotten it.
    """
    for router, oil in wanted.items():
        found = outputs(family, router, group)
        if found != oil:
            return "{} forwards to {}, not {}".format(router, found, oil)
    return None


def packets_at_h3(group):
    "How many packets come to the member in two seconds, None for some"
    found = app_helper.collect_receiver_sources("h3", group, "h3-eth0", duration=2)
    return None if found.get("sources") else "no packet arrives"


# The branch to r3 has the member. r4 has none and prunes.
FLOWS = {"r1": ["r1-eth1"], "r2": ["r2-eth1"], "r3": ["r3-eth1"], "r4": []}
PRUNED = {"r1": [], "r2": [], "r3": [], "r4": []}


def reaches_h3(family, group):
    "None while the flow goes to the member and nowhere else"
    return goes_out_of(family, group, FLOWS)


def start(family, group):
    "The member joins, the source sends, and the flow is there"
    app_helper.run_join("h3", group, join_intf="h3-eth0")
    app_helper.run_traffic("h1", group, bind_intf="h1-eth0")
    expect("the flow begins", functools.partial(reaches_h3, family, group), 60)
    expect("the member hears it", functools.partial(packets_at_h3, group), 10)


def stop_hosts():
    "Nobody sends or listens"
    for host in ("h1", "h3", "h4"):
        app_helper.stop_host(host)


@pytest.fixture(params=sorted(FAMILIES))
def family(request):
    "One family after the other, and silent hosts afterwards"
    yield FAMILIES[request.param]
    stop_hosts()


def test_neighbors(family):
    "The routers know each other and the way to the source"

    def ready():
        for router, count in (("r1", 1), ("r2", 3), ("r3", 1), ("r4", 1)):
            gear = get_topogen().gears[router]
            show = "show {} pim neighbor json".format(family["ip"])
            found = gear.vtysh_cmd(show, isjson=True)
            found = sum(len(v) for v in found.values() if isinstance(v, dict))
            if found != count:
                return "{} has {} neighbors, not {}".format(router, found, count)
            show = "show {} route {} json".format(family["ip"], family["net"])
            if family["net"] not in gear.vtysh_cmd(show, isjson=True):
                return "{} has no route to the source".format(router)
        return None

    expect("the network", ready, 90)


def test_source_pauses(family):
    """
    The source pauses until the router of the member forgot the flow, and comes
    back while the ones before it may still know it.
    """
    group = family["group"].format(11)
    start(family, group)
    app_helper.stop_host("h1")

    def forgotten():
        return "r3 has the flow" if outputs(family, "r3", group) else None

    logger.info("the source is silent")
    expect("the flow ends", forgotten, 2 * KEEP_ALIVE + 40)
    app_helper.run_traffic("h1", group, bind_intf="h1-eth0")
    expect("the member hears it", functools.partial(packets_at_h3, group), 20)
    # r4 does not prune again while its last Prune may be in force
    expect("the flow is back", functools.partial(reaches_h3, family, group), HOLD + 20)


def test_member_comes_back(family):
    """
    Without its member the flow is pruned at each router, and stays so while the
    source sends. A member that comes back gets it at once.
    """
    group = family["group"].format(12)
    start(family, group)
    app_helper.stop_host("h3")
    pruned = functools.partial(goes_out_of, family, group, PRUNED)
    expect("the flow is pruned", pruned, 30)
    lasts("the flow stays pruned", pruned, KEEP_ALIVE + HOLD + 20)

    app_helper.run_join("h3", group, join_intf="h3-eth0")
    expect("the flow is grafted", functools.partial(reaches_h3, family, group), 15)
    expect("the member hears it", functools.partial(packets_at_h3, group), 5)


def test_group_turns_sparse_and_dense(family):
    """
    The group gets an RP and loses it again while the flow runs. The flow is of
    one kind at each router, and the member has it with either.
    """
    group = family["group"].format(13)
    rp = "rp {} {}".format(family["rp"], family["range"].format(13))
    start(family, group)

    def kind(dense):
        for router in ("r1", "r2", "r3"):
            flags = flow_of(family, router, group).get("flags", "")
            if ("D" in flags) != dense or ("S" in flags) == dense:
                return "the flags of {} are {!r}".format(router, flags)
        return packets_at_h3(group)

    expect("a dense flow", functools.partial(kind, True), 5)
    configure(family, rp)
    expect("the flow turns sparse", functools.partial(kind, False), 60)
    configure(family, "no " + rp)
    expect("the flow turns dense", functools.partial(kind, True), 20)
    expect("it is flooded", functools.partial(reaches_h3, family, group), 20)

    # nothing of the sparse flow ends it later
    lasts(
        "the flow stays dense",
        functools.partial(reaches_h3, family, group),
        HOLD + 20,
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
