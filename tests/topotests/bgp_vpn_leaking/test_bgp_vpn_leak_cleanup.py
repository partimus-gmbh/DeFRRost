#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Cleanups of classic bgpd decided by what was published, not by
what could be installed now.

r1 is a classic PE and the route reflector of r2 and r3 in IPv4 VPN. r2
sends the VPN route 10.99.1.0/24 (RD 65002:1, route-target 65001:301); r3
is downstream and sees what r1 keeps of the VPN. On r1, BLUE imports
GREEN (`import vrf GREEN`), whose export route-target is 65001:301: BLUE's
import is the only local interest in 65001:301. ORANGE has no router-id of
its own configuration: zebra gives it.

The tests run in this order and each builds on the state the one before
left:

- No retain: with `no bgp retain route-target all`, BLUE's named import
  is no interest in r2's route (it takes GREEN's routes only): r2's route
  goes from r1's VPN table and from r3, and stays away when the import or
  the VRF goes and comes back. retain-all brings it back.
- BLUE, the only importer of GREEN, ends: GREEN exports to no VRF any
  more, and `export vpn` on GREEN is taken and reaches r3.
- BLUE (made again) imports ORANGE, whose RD and route-targets are
  generated from its router-id. zebra changes ORANGE's router-id (the
  router-id zebra's configuration gives the VRF, so the value is known and
  does not depend on zebra's choice among the addresses): the RD, the
  route-targets and BLUE's import route-targets follow it.
"""

import functools
import json
import os
import re

import pytest
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: leak_cleanup_frr.conf and the run-time text"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))

REMOTE_RD = "65002:1"
REMOTE_NET = "10.99.1.0/24"
GREEN_RD = "65001:3"
GREEN_NET = "10.30.1.0/24"
ORANGE_NET = "10.40.1.0/24"
ORANGE_OLD_ID = "10.40.1.1"
ORANGE_NEW_ID = "10.40.9.9"


def build_topo(tgen):
    "r1-eth0 towards r2 (s1), r1-eth1 towards r3 (s2)"
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])
    tgen.add_switch("s2").add_link(tgen.gears["r1"])
    tgen.gears["s2"].add_link(tgen.gears["r3"])


def make_vrf(r1, vrf, table, dev=None, address=None):
    r1.run("ip link add {} type vrf table {}".format(vrf, table))
    r1.run("ip link set {} up".format(vrf))
    if not dev:
        return
    r1.run("ip link add {} type dummy".format(dev))
    r1.run("ip link set {} master {}".format(dev, vrf))
    r1.run("ip link set {} up".format(dev))
    r1.run("ip address add {} dev {}".format(address, dev))


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    make_vrf(r1, "GREEN", 30, "green0", "10.30.1.1/24")
    make_vrf(r1, "ORANGE", 40, "orange0", "10.40.1.1/24")
    make_vrf(r1, "BLUE", 20)

    for rname in ["r1", "r2", "r3"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/leak_cleanup_frr.conf".format(rname))
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(func, what, count=60):
    "Wait for func to answer None, else fail with what."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def routers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]


def vpn_paths(router, rd, prefix):
    "The paths of prefix under rd in the VPN table of router ([] when none)."
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 vpn rd {} {} json".format(rd, prefix))
    )
    return output.get(rd, {}).get("paths", [])


def vpn_has(router, rd, prefix):
    return (
        None
        if vpn_paths(router, rd, prefix)
        else "{}: {} {} missing".format(router.name, rd, prefix)
    )


def vpn_lacks(router, rd, prefix):
    return (
        "{}: {} {} still there".format(router.name, rd, prefix)
        if vpn_paths(router, rd, prefix)
        else None
    )


def vrf_routes(router, vrf):
    output = json.loads(
        router.vtysh_cmd("show bgp vrf {} ipv4 unicast json".format(vrf))
    )
    return output.get("routes", {})


def vrf_has(router, vrf, prefix):
    return (
        None
        if prefix in vrf_routes(router, vrf)
        else "{} not in {}".format(prefix, vrf)
    )


def route_leak(router, vrf):
    "What r1 shows of the leaking of vrf in IPv4 unicast."
    return json.loads(
        router.vtysh_cmd("show bgp vrf {} ipv4 unicast route-leak json".format(vrf))
    )


def instance(router, vrf, *lines):
    "lines in IPv4 unicast of vrf's instance at router: what vtysh printed."
    return router.vtysh_cmd(
        "\n".join(
            [
                "configure terminal",
                "router bgp 65001 vrf {}".format(vrf),
                "address-family ipv4 unicast",
            ]
            + list(lines)
        )
    )


def retain(r1, on):
    r1.vtysh_cmd(
        "\n".join(
            [
                "configure terminal",
                "router bgp 65001",
                "address-family ipv4 vpn",
                "{}bgp retain route-target all".format("" if on else "no "),
            ]
        )
    )


def remote_everywhere(r1, r3, what):
    for router in [r1, r3]:
        expect(
            functools.partial(vpn_has, router, REMOTE_RD, REMOTE_NET),
            "{}: r2's route at {}".format(what, router.name),
        )


def remote_nowhere(r1, r3, what):
    for router in [r1, r3]:
        expect(
            functools.partial(vpn_lacks, router, REMOTE_RD, REMOTE_NET),
            "{}: r2's route still at {}".format(what, router.name),
        )


def test_start():
    "r2's route at r1 and r3; GREEN's route in BLUE."
    r1, _, r3 = routers()
    remote_everywhere(r1, r3, "start")
    expect(functools.partial(vrf_has, r1, "BLUE", GREEN_NET), "GREEN's route in BLUE")


def test_no_retain_last_import_vrf():
    """
    Without
    retain-all the only importer of 65001:301 is BLUE's import of GREEN,
    a named import, which takes GREEN's routes and never a route of a peer
    (vpn_leak_to_vrf_update_onevrf()). It is no interest in r2's route:
    r2's route goes from r1's VPN table and from r3 with retain-all, as a
    cold start without retain-all has it, and stays away when the import
    goes and comes back. GREEN's route stays in BLUE throughout.
    """
    r1, _, r3 = routers()
    retain(r1, False)
    remote_nowhere(r1, r3, "no retain, BLUE imports GREEN only")
    expect(functools.partial(vrf_has, r1, "BLUE", GREEN_NET), "GREEN's route in BLUE")

    instance(r1, "BLUE", "no import vrf GREEN")
    remote_nowhere(r1, r3, "the last import vrf removed")

    instance(r1, "BLUE", "import vrf GREEN")
    expect(functools.partial(vrf_has, r1, "BLUE", GREEN_NET), "GREEN's route back")
    remote_nowhere(r1, r3, "the import back")


def test_no_retain_vrf_down():
    """
    The VRF-down prune (as above, BLUE's named import is no
    interest in r2's route): BLUE's VRF goes and comes
    back, r2's route stays away from r1 and r3, GREEN's route comes back
    into BLUE. retain-all again: r2's route returns.
    """
    r1, _, r3 = routers()
    r1.run("ip link del BLUE")
    remote_nowhere(r1, r3, "the VRF BLUE down")

    r1.run("ip link add BLUE type vrf table 20")
    r1.run("ip link set BLUE up")
    expect(functools.partial(vrf_has, r1, "BLUE", GREEN_NET), "GREEN's route in BLUE")
    remote_nowhere(r1, r3, "the VRF BLUE back")
    retain(r1, True)
    remote_everywhere(r1, r3, "retain-all again")


def test_importer_ends():
    """
    BLUE, the only importer of GREEN, ends (GREEN imports
    nothing). GREEN exports to no VRF any more, as after a cold start
    without BLUE, and an ordinary `export vpn` on GREEN is taken: GREEN's
    route reaches r3 under its RD.
    """
    r1, _, r3 = routers()
    leak = route_leak(r1, "GREEN")
    assert leak.get("exportToVrfs") == ["BLUE"], leak

    r1.vtysh_cmd("configure terminal\nno router bgp 65001 vrf BLUE")

    def green_exports_to_none():
        leak = route_leak(r1, "GREEN")
        if leak.get("exportToVrfs") != "none":
            return "GREEN still exports to {}".format(leak.get("exportToVrfs"))
        return None

    expect(green_exports_to_none, "GREEN after the end of BLUE")

    output = instance(
        r1,
        "GREEN",
        "rd vpn export {}".format(GREEN_RD),
        "label vpn export auto",
        "export vpn",
    )
    assert "Please unconfigure" not in output, output
    expect(
        functools.partial(vpn_has, r3, GREEN_RD, GREEN_NET),
        "GREEN's route at r3",
    )

    instance(
        r1,
        "GREEN",
        "no export vpn",
        "no label vpn export auto",
        "no rd vpn export",
    )
    expect(
        functools.partial(vpn_lacks, r3, GREEN_RD, GREEN_NET),
        "GREEN's route gone from r3",
    )


def orange_router_id(r1):
    """
    ORANGE's router-id in bgpd: the header of its table (the summary has
    none without a neighbor).
    """
    output = json.loads(r1.vtysh_cmd("show bgp vrf ORANGE ipv4 unicast json"))
    return output.get("routerId")


def zebra_orange_router_id(r1):
    "The router-id zebra's configuration gives VRF ORANGE (None: none)."
    output = r1.vtysh_cmd("show ip router-id vrf ORANGE")
    found = re.search(r"router-id (\S+) vrf ORANGE", output)
    return found.group(1) if found else None


def generated_from(r1, router_id):
    """
    A check: ORANGE's RD and export route-targets are the ones router_id
    generates, and BLUE imports exactly ORANGE's route-targets.
    """

    def check():
        orange = route_leak(r1, "ORANGE")
        blue = route_leak(r1, "BLUE")
        rd = orange.get("routeDistinguisher", "")
        rts = orange.get("exportRts", "")
        if not rd.startswith(router_id + ":"):
            return "ORANGE's RD {} not of {}".format(rd, router_id)
        if "{}:".format(router_id) not in rts:
            return "ORANGE's route-targets {} not of {}".format(rts, router_id)
        if blue.get("importRts") != rts:
            return "BLUE imports {}, ORANGE exports {}".format(
                blue.get("importRts"), rts
            )
        return None

    return check


def test_router_id_from_zebra():
    """
    BLUE (made again) imports ORANGE, which has no RD and no
    route-target configured: both are generated from ORANGE's router-id,
    which zebra gives (zebra's configuration sets it, see leak_cleanup_frr.conf).
    zebra changes it (no session holds the old one): the RD, the
    route-targets and BLUE's import
    route-targets follow, as a cold start with the new router-id has them,
    and BLUE still has ORANGE's route.
    """
    r1, _, _ = routers()
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001 vrf BLUE\n bgp router-id 192.0.2.1"
    )
    instance(r1, "BLUE", "import vrf ORANGE")
    expect(functools.partial(vrf_has, r1, "BLUE", ORANGE_NET), "ORANGE's route in BLUE")
    old = zebra_orange_router_id(r1)
    assert old == ORANGE_OLD_ID, "zebra's router-id of ORANGE {}".format(old)

    def router_id_is(want):
        got = orange_router_id(r1)
        return None if got == want else "bgpd's router-id of ORANGE {}".format(got)

    expect(functools.partial(router_id_is, old), "bgpd takes zebra's router-id")
    expect(generated_from(r1, old), "the RD and route-targets of {}".format(old))
    old_rd = leak_state(r1)["rd"]

    r1.vtysh_cmd(
        "configure terminal\nvrf ORANGE\n ip router-id {}".format(ORANGE_NEW_ID)
    )
    got = zebra_orange_router_id(r1)
    assert got == ORANGE_NEW_ID, "zebra's router-id of ORANGE {}".format(got)

    expect(
        functools.partial(router_id_is, ORANGE_NEW_ID),
        "bgpd takes zebra's new router-id of ORANGE",
    )
    expect(
        generated_from(r1, ORANGE_NEW_ID),
        "the RD and route-targets of {}".format(ORANGE_NEW_ID),
    )
    expect(functools.partial(vrf_has, r1, "BLUE", ORANGE_NET), "ORANGE's route in BLUE")

    # The whole RD, the downstream peer, and a
    # cold start of the same configuration: the router-id part
    # alone and the live state alone showed neither.
    live = leak_state(r1)
    assert live["rd"] == "{}:{}".format(ORANGE_NEW_ID, index_of(old_rd)), (
        "ORANGE's RD {} after the change, not the new router-id with the "
        "index of {}".format(live["rd"], old_rd)
    )
    _, r2, r3 = routers()
    for rd in (old_rd, live["rd"]):
        expect(
            functools.partial(vpn_lacks, r3, rd, ORANGE_NET),
            "ORANGE's named export under {} reached r3".format(rd),
        )

    before = [(r2, connections(r2)), (r3, connections(r3))]
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.net.killRouterDaemons(["bgpd"])
    error = r1.net.startRouterDaemons(["bgpd"])
    assert error == "", "r1: starting bgpd: {}".format(error)
    for peer, count in before:
        expect(
            functools.partial(new_session, peer, count),
            "{}'s session to r1 after the restart of bgpd".format(peer.name),
            count=90,
        )
    expect(
        functools.partial(router_id_is, ORANGE_NEW_ID),
        "bgpd takes zebra's router-id of ORANGE at its start",
    )
    expect(
        generated_from(r1, ORANGE_NEW_ID),
        "the RD and route-targets of {} at a start".format(ORANGE_NEW_ID),
    )
    cold = leak_state(r1)
    # the index is given at the start in the order the instances are made:
    # the RD's index part may differ, the route-targets follow the RD
    assert index_free(cold) == index_free(live), "cold start {}, live {}".format(
        cold, live
    )
    expect(
        functools.partial(vrf_has, r1, "BLUE", ORANGE_NET),
        "ORANGE's route in BLUE at a start",
    )
    expect(
        functools.partial(vpn_lacks, r3, cold["rd"], ORANGE_NET),
        "ORANGE's named export reached r3 at a start",
    )


def leak_state(r1):
    "ORANGE's RD and export route-targets and BLUE's import route-targets."
    orange = route_leak(r1, "ORANGE")
    return {
        "rd": orange.get("routeDistinguisher", ""),
        "export": orange.get("exportRts", ""),
        "import": route_leak(r1, "BLUE").get("importRts"),
    }


def index_of(rd):
    "The index part of a generated RD router-id:index."
    return rd.rsplit(":", 1)[-1]


def index_free(state):
    "state with the RD's index in each value replaced, to compare two starts."
    index = ":" + index_of(state["rd"])
    return {key: str(value).replace(index, ":N") for key, value in state.items()}


def connections(router):
    "How many sessions router has established with r1 so far."
    output = json.loads(router.vtysh_cmd("show bgp neighbors json"))
    return sum(peer.get("connectionsEstablished", 0) for peer in output.values())


def new_session(router, before):
    "A check: router has a session to r1 newer than the count before."
    output = json.loads(router.vtysh_cmd("show bgp neighbors json"))
    up = [peer.get("bgpState") == "Established" for peer in output.values()]
    if connections(router) > before and up and all(up):
        return None
    return "{}: no new session to r1".format(router.name)


if __name__ == "__main__":
    args = ["-s"] + os.sys.argv[1:]
    os.sys.exit(pytest.main(args))
