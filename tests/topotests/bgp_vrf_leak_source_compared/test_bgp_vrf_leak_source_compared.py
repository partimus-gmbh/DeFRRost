#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A tenant imports the route of another one and has one of its own beside it. The
copy is compared with the MED and the AS path of its source, not with those that
the import policy wrote into it. So another MED of the source can decide for the
other route while the copy stays as it is, and the tenant selects again.

    red<n> (AS 65002) ---- red-X   r1 (AS 65001)
                             |  import, the policy sets MED 0 and AS path 65002
    green<n> (AS 65002) -- green-X r1 ---- r2 (AS 65003)

There is one pair for each way X to import: green-name by the name of red-name,
green-target by a route target, and red-both and green-both import from each other.
Both speakers of a pair send the same prefix. Their community says who sent it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_feed, topotest
from lib.common_config import shutdown_bringup_interface_in_kernel
from lib.mgmt_edit import config_loads_ok, edit_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PAIRS = ("name", "target", "both")
SIDES = ("red", "green")
SPEAKERS_AS = 65002
COMMUNITY = {"red": 1, "green": 2}


def net(side, pair):
    "The link of side of pair: r1 is .1, the speaker .2, r2 .3."
    return "10.0.%d%d" % (PAIRS.index(pair) + 1, SIDES.index(side) + 1)


def speaker(side, pair):
    "The host that is the speaker on that link."
    return "%s%d" % (side, PAIRS.index(pair) + 1)


def prefix_of(pair, case):
    "A prefix for a case alone."
    return "10.%d.%d.0/24" % (101 + PAIRS.index(pair), case)


def build_topo(tgen):
    "The topology above."
    r1, r2 = tgen.add_router("r1"), tgen.add_router("r2")
    for pair in PAIRS:
        for side in SIDES:
            link = tgen.add_switch("sw%d" % (len(tgen.gears) + 1))
            link.add_link(r1)
            address = net(side, pair)
            link.add_link(
                tgen.add_host(
                    speaker(side, pair), address + ".2/24", "via %s.1" % address
                )
            )
            if side == "green":
                link.add_link(r2)


def expect(check, *args, count=60):
    "Run check(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: check(*args), None, count=count, wait=1)
    assert result is None, result


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    links = [(side, pair) for pair in PAIRS for side in SIDES]
    for number, (side, pair) in enumerate(links):
        vrf = "%s-%s" % (side, pair)
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, 1001 + number))
        shutdown_bringup_interface_in_kernel(tgen, "r1", vrf, True)
        r1.cmd_raises("ip link set r1-eth%d master %s" % (number, vrf))
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_sessions(r1):
    "Every session of r1 is up."
    for pair in PAIRS:
        for side in SIDES:
            out = r1.vtysh_cmd(
                "show bgp vrf %s-%s ipv4 unicast summary json" % (side, pair),
                isjson=True,
            )
            last = ("2", "3") if side == "green" else ("2",)
            peers = {
                "%s.%s" % (net(side, pair), host): {"state": "Established"}
                for host in last
            }
            wrong = topotest.json_cmp(out, {"peers": peers})
            if wrong:
                return wrong
    return None


@pytest.fixture(scope="module", name="feeds")
def fixture_feeds(tgen):
    "The speakers, every session up."
    config_loads_ok(tgen.gears["r1"])
    config_loads_ok(tgen.gears["r2"])
    feeds = {}
    for pair in PAIRS:
        for side in SIDES:
            address = net(side, pair)
            feeds[(side, pair)] = bgp_feed.Feed(
                tgen.gears[speaker(side, pair)],
                address + ".2",
                address + ".1",
                SPEAKERS_AS,
            )
    expect(check_sessions, tgen.gears["r1"])
    yield feeds
    for feed in feeds.values():
        feed.stop()


def send(feeds, side, pair, prefix, med=None, behind=()):
    "The speaker of side sends prefix, which it has over the ASes behind."
    feeds[(side, pair)].send(
        bgp_feed.announce(
            prefix,
            net(side, pair) + ".2",
            as_path=[SPEAKERS_AS, *behind],
            med=med,
            communities=[(SPEAKERS_AS, COMMUNITY[side])],
        )
    )


def paths(router, table, prefix):
    "The paths of prefix in a table of BGP, and the version of the prefix."
    cmd = "show bgp %s ipv4 unicast %s json" % (table, prefix)
    out = router.vtysh_cmd(cmd, isjson=True)
    return out.get("paths", []), out.get("version")


def sent_by(found):
    "The sides that the best one of these paths is from."
    texts = [
        path.get("community", {}).get("string", "")
        for path in found
        if path.get("bestpath", {}).get("overall")
    ]
    return [
        side
        for text in texts
        for side in SIDES
        if text == "%d:%d" % (SPEAKERS_AS, COMMUNITY[side])
    ]


def gateways(r1, pair, prefix):
    "The sides that zebra sends the packets of green to."
    out = r1.vtysh_cmd(
        "show ip route vrf green-%s %s json" % (pair, prefix), isjson=True
    )
    hops = {
        hop.get("ip")
        for route in out.get(prefix, [])
        if route.get("selected")
        for hop in route.get("nexthops", [])
        if hop.get("active")
    }
    return [side for side in SIDES if net(side, pair) + ".2" in hops]


def check_taken(tgen, pair, prefix, side):
    "green, zebra and the neighbor of green have the route of side."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    got = {
        "the best path of green": sent_by(paths(r1, "vrf green-" + pair, prefix)[0]),
        "the gateway of zebra": gateways(r1, pair, prefix),
        "what r2 has": sent_by(paths(r2, "", prefix)[0]),
    }
    return None if got == dict.fromkeys(got, [side]) else got


def updates_sent(r1, pair):
    "The UPDATEs that green sent to r2."
    address = net("green", pair) + ".3"
    out = r1.vtysh_cmd(
        "show bgp vrf green-%s neighbors %s json" % (pair, address), isjson=True
    )
    return out[address]["messageStats"]["updatesSent"]


def zebra_told(r1):
    "The IPv4 routes that bgpd sent to zebra, in every VRF."
    out = r1.vtysh_cmd("show zebra client json", isjson=True)
    return sum(
        client["ipv4Routes"]["add"] + client["ipv4Routes"]["update"]
        for client in out["bgp"]
    )


def comparisons(r1, pair):
    "The comparisons of two paths in the tenants of pair and in the VPN table."
    out = {}
    for table in ("vrf red-" + pair, "vrf green-" + pair, ""):
        answer = r1.vtysh_cmd(
            "show bgp %s ipv4 unicast statistics json" % table, isjson=True
        )
        ((found,),) = answer.values()
        out[table] = found["bgpBestPathCalls"]
    return out


def all_went_through(tgen, feeds, pair, prefix):
    """A prefix that nobody had goes from red to r2. What was in front of it has
    been sent then."""
    send(feeds, "red", pair, prefix, med=10)
    expect(check_taken, tgen, pair, prefix, "red")


@pytest.mark.parametrize("pair", PAIRS)
def test_med_of_the_source(tgen, feeds, pair):
    "The MED of red's route goes over the one of green's own, and back."
    prefix = prefix_of(pair, 1)
    send(feeds, "red", pair, prefix, med=10)
    send(feeds, "green", pair, prefix, med=50)
    expect(check_taken, tgen, pair, prefix, "red")
    send(feeds, "red", pair, prefix, med=100)
    expect(check_taken, tgen, pair, prefix, "green", count=20)
    send(feeds, "red", pair, prefix, med=10)
    expect(check_taken, tgen, pair, prefix, "red", count=20)


@pytest.mark.parametrize("pair", PAIRS)
def test_as_path_of_the_source(tgen, feeds, pair):
    "The AS path of red's route gets longer than the one of green's own, and back."
    prefix = prefix_of(pair, 2)
    send(feeds, "red", pair, prefix)
    send(feeds, "green", pair, prefix, behind=[65010])
    expect(check_taken, tgen, pair, prefix, "red")
    send(feeds, "red", pair, prefix, behind=[65020, 65030])
    expect(check_taken, tgen, pair, prefix, "green", count=20)
    send(feeds, "red", pair, prefix)
    expect(check_taken, tgen, pair, prefix, "red", count=20)


def test_imported_attributes(tgen, feeds):
    """With use-imported-attributes the MED 0 of the copy counts and not the one of
    its source: red's route stays. Without it the source counts again."""
    r1, prefix = tgen.gears["r1"], prefix_of("name", 20)
    setting = vrf_xpath("green-name", "/frr-bgp:bgp/best-path/use-imported-attributes")
    edit_ok(r1, "merge", setting, {"frr-bgp:use-imported-attributes": True})
    send(feeds, "red", "name", prefix, med=10)
    send(feeds, "green", "name", prefix, med=50)
    expect(check_taken, tgen, "name", prefix, "red")
    send(feeds, "red", "name", prefix, med=100)
    all_went_through(tgen, feeds, "name", prefix_of("name", 21))
    assert check_taken(tgen, "name", prefix, "red") is None
    edit_ok(r1, "delete", setting)
    expect(check_taken, tgen, "name", prefix, "green", count=20)
    send(feeds, "red", "name", prefix, med=10)
    expect(check_taken, tgen, "name", prefix, "red", count=20)


def check_gateways(r1, pair, prefix, sides):
    "zebra sends the packets of green to sides."
    got = gateways(r1, pair, prefix)
    return None if got == sides else "the gateways are those of %s" % got


def test_multipath_with_the_source(tgen, feeds):
    """Red's route is the best one and green's own, as good as that, stays beside it.
    Then red's is the worse one, and at last the better one."""
    r1, prefix = tgen.gears["r1"], prefix_of("name", 3)
    send(feeds, "red", "name", prefix, med=50)
    expect(check_gateways, r1, "name", prefix, ["red"])
    send(feeds, "green", "name", prefix, med=50)
    expect(check_gateways, r1, "name", prefix, ["red", "green"])
    send(feeds, "red", "name", prefix, med=60)
    expect(check_gateways, r1, "name", prefix, ["green"], count=20)
    send(feeds, "red", "name", prefix, med=40)
    expect(check_gateways, r1, "name", prefix, ["red"], count=20)


@pytest.mark.parametrize("pair", PAIRS)
def test_same_message_again(tgen, feeds, pair):
    "Neither zebra nor r2 hears of it, and nothing is compared."
    r1, prefix = tgen.gears["r1"], prefix_of(pair, 4)
    send(feeds, "red", pair, prefix, med=100)
    send(feeds, "green", pair, prefix, med=50)
    expect(check_taken, tgen, pair, prefix, "green")
    all_went_through(tgen, feeds, pair, prefix_of(pair, 5))

    version = paths(r1, "vrf green-" + pair, prefix)[1]
    sent, told = updates_sent(r1, pair), zebra_told(r1)
    compared = comparisons(r1, pair)
    send(feeds, "red", pair, prefix, med=100)
    all_went_through(tgen, feeds, pair, prefix_of(pair, 6))
    assert paths(r1, "vrf green-" + pair, prefix)[1] == version
    assert comparisons(r1, pair) == compared
    # the last prefix: once to r2, and to zebra for red and for green
    assert updates_sent(r1, pair) - sent == 1
    assert zebra_told(r1) - told == 2


@pytest.mark.parametrize("pair", PAIRS)
def test_med_that_changes_nothing(tgen, feeds, pair):
    "Another MED of red's route, which is still the better one: r2 hears nothing."
    r1, prefix = tgen.gears["r1"], prefix_of(pair, 7)
    send(feeds, "red", pair, prefix, med=10)
    send(feeds, "green", pair, prefix, med=50)
    expect(check_taken, tgen, pair, prefix, "red")
    all_went_through(tgen, feeds, pair, prefix_of(pair, 8))

    version = paths(r1, "vrf green-" + pair, prefix)[1]
    sent, told = updates_sent(r1, pair), zebra_told(r1)
    send(feeds, "red", pair, prefix, med=20)
    all_went_through(tgen, feeds, pair, prefix_of(pair, 9))
    assert paths(r1, "vrf green-" + pair, prefix)[1] == version
    assert updates_sent(r1, pair) - sent == 1
    # the last prefix in red and in green, and the other MED in red
    assert zebra_told(r1) - told == 3


def test_two_tenants_come_to_rest(tgen, feeds):
    "Each of them has a copy of the other's route. Behind a change nobody compares."
    r1, prefix = tgen.gears["r1"], prefix_of("both", 10)
    send(feeds, "red", "both", prefix, med=10)
    send(feeds, "green", "both", prefix, med=50)
    expect(check_taken, tgen, "both", prefix, "red")
    for number, med in enumerate((100, 10, 100)):
        send(feeds, "red", "both", prefix, med=med)
        side = "green" if med == 100 else "red"
        expect(check_taken, tgen, "both", prefix, side, count=20)
        all_went_through(tgen, feeds, "both", prefix_of("both", 11 + 2 * number))
        compared = comparisons(r1, "both")
        all_went_through(tgen, feeds, "both", prefix_of("both", 12 + 2 * number))
        assert comparisons(r1, "both") == compared


def test_neighbor_again_with_add_path(tgen, feeds):
    """r2 takes each path of green. The neighbor of red restarts and sends its route
    again, as it was: zebra hears nothing. Then the route of green that is not the
    best one changes: r2 hears of it, zebra does not."""
    r1, prefix = tgen.gears["r1"], prefix_of("name", 30)
    address = net("red", "name")
    setting = vrf_xpath(
        "green-name",
        "/frr-bgp:bgp/neighbor[address='%s.3']/address-family/ipv4-unicast/addpath"
        % net("green", "name"),
    )

    def red_feed(**kwargs):
        feeds[("red", "name")].stop()
        feeds[("red", "name")] = bgp_feed.Feed(
            tgen.gears[speaker("red", "name")],
            address + ".2",
            address + ".1",
            SPEAKERS_AS,
            **kwargs,
        )
        expect(check_sessions, r1, count=120)

    edit_ok(r1, "merge", setting, {"frr-bgp:addpath": {"send": "all"}})
    red_feed(restart=(600, 600))
    send(feeds, "red", "name", prefix, med=10)
    send(feeds, "green", "name", prefix, med=50)
    expect(check_taken, tgen, "name", prefix, "red")
    expect(
        lambda: None if len(paths(tgen.gears["r2"], "", prefix)[0]) == 2 else "one path"
    )
    all_went_through(tgen, feeds, "name", prefix_of("name", 31))

    version = paths(r1, "vrf green-name", prefix)[1]
    sent, told = updates_sent(r1, "name"), zebra_told(r1)
    red_feed(restart=(600, 600))
    send(feeds, "red", "name", prefix, med=10)
    all_went_through(tgen, feeds, "name", prefix_of("name", 32))
    assert paths(r1, "vrf green-name", prefix)[1] == version
    # the last prefix: once to r2, and to zebra for red and for green
    assert updates_sent(r1, "name") - sent == 1
    assert zebra_told(r1) - told == 2

    send(feeds, "green", "name", prefix, med=50, behind=[65010])
    all_went_through(tgen, feeds, "name", prefix_of("name", 33))
    assert paths(r1, "vrf green-name", prefix)[1] == version
    assert updates_sent(r1, "name") - sent == 3
    assert zebra_told(r1) - told == 4
    assert sorted(
        path["aspath"]["length"] for path in paths(tgen.gears["r2"], "", prefix)[0]
    ) == [2, 3]

    edit_ok(r1, "delete", setting)
    red_feed()


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
