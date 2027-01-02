#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route reflected back with ACCEPT_OWN, decided by what was
stored.

r1 is a PE, r2 its route reflector. RED exports 10.10.1.0/24 with
RD 65001:1 and route-target 65001:101; r2 sends it back to r1 with
ACCEPT_OWN and the route-targets 65001:101 and 65001:201. r1 admits it
(RED exports 65001:101) and imports it into BLUE (RD 65001:2, imports
65001:201); RED's own export carries 65001:101 only, so BLUE has the route
through the reflected path alone. r1 keeps r2's routes (soft
reconfiguration inbound) and retains every VPN route.

Each state is observed where it shows: r1's VPN table (the path of r2),
BLUE's table, and zebra's BLUE table. A fresh session to r2 is the cold
start of the same configuration.

- RED exports 65001:102 instead of 65001:101: no VRF exports the
  route-target r2's path carries, the replay rejects it: the path and its
  import into BLUE go, as after a fresh session. RED back to 65001:101: the
  path and the import return. The same without retain-all.
- BLUE takes the RD of a reflected VPN network of r1 (65001:9, no VRF
  exports with it): the route carries BLUE's own RD and is never imported
  there. BLUE without an RD: the route is imported again, also after a
  fresh session.
- Last, as it changes the session configuration: without stored routes
  and without retain-all, one commit of the route-targets of BLUE changes the import
  (the soft clear of the VPN peers) and the export route-targets of a VRF
  (the accept-own replay): r2 receives one ROUTE-REFRESH.
"""

import functools
import json
import os

import pytest
from lib import topotest
from lib.topogen import Topogen, get_topogen

os.sys.path.append(os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from leaking_lib import (
    bgp_merge,
    bgp_remove,
    export_rts,
    leaking,
    leaking_remove,
    rd,
    retain_all,
    rts,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

RED_RD = "65001:1"
RED_NET = "10.10.1.0/24"
RED = (RED_RD, RED_NET)
# a VPN network of r1's default instance, under an RD no VRF exports with
STATIC_RD = "65001:9"
STATIC_NET = "10.10.9.0/24"
STATIC = (STATIC_RD, STATIC_NET)
R1 = "10.0.12.1"
R2 = "10.0.12.2"


def build_topo(tgen):
    "r1-eth0 towards r2 (s1)"
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for cmd in [
        "ip link add RED type vrf table 10",
        "ip link set RED up",
        "ip link add red0 type dummy",
        "ip link set red0 master RED",
        "ip link set red0 up",
        "ip address add 10.10.1.1/24 dev red0",
        "ip link add BLUE type vrf table 20",
        "ip link set BLUE up",
    ]:
        r1.run(cmd)

    for rname in ["r1", "r2"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/accept_own_replay_frr.conf".format(rname))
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
    return tgen.gears["r1"], tgen.gears["r2"]


def reflected_paths(r1, route=RED):
    "The paths of route (RD, prefix) in r1's VPN table that r2 sent."
    route_rd, net = route
    output = json.loads(
        r1.vtysh_cmd("show bgp ipv4 vpn rd {} {} json".format(route_rd, net))
    )
    return [
        path
        for path in output.get(route_rd, {}).get("paths", [])
        if path.get("peer", {}).get("peerId") == R2
    ]


def blue_has_bgp(r1, net=RED_NET):
    output = json.loads(r1.vtysh_cmd("show bgp vrf BLUE ipv4 unicast json"))
    return net in output.get("routes", {})


def blue_has_zebra(r1, net=RED_NET):
    output = json.loads(r1.vtysh_cmd("show ip route vrf BLUE {} json".format(net)))
    return net in output


def admitted(r1, route=RED):
    "A check: r2's path of route in r1's VPN table and its import in BLUE."
    net = route[1]

    def check():
        if len(reflected_paths(r1, route)) != 1:
            return "r1 holds {} paths of r2".format(len(reflected_paths(r1, route)))
        if not blue_has_bgp(r1, net):
            return "BLUE lacks {}".format(net)
        return None

    return check


def rejected(r1):
    "A check: no path of r2 in r1's VPN table, nothing of it in BLUE or zebra."

    def check():
        if reflected_paths(r1):
            return "r1 still holds r2's path"
        if blue_has_bgp(r1):
            return "BLUE still has {}".format(RED_NET)
        if blue_has_zebra(r1):
            return "zebra's BLUE still has {}".format(RED_NET)
        return None

    return check


def not_in_blue(r1, route=RED):
    "A check: r2's path of route admitted, nothing of it in BLUE or zebra."
    net = route[1]

    def check():
        if len(reflected_paths(r1, route)) != 1:
            return "r1 holds {} paths of r2".format(len(reflected_paths(r1, route)))
        if blue_has_bgp(r1, net):
            return "BLUE has {}".format(net)
        if blue_has_zebra(r1, net):
            return "zebra's BLUE has {}".format(net)
        return None

    return check


def established(r1):
    output = json.loads(r1.vtysh_cmd("show bgp neighbors {} json".format(R2)))
    state = output.get(R2, {}).get("bgpState")
    return None if state == "Established" else "r1's session to r2 {}".format(state)


def received(r1):
    "r2's route is in r1's Adj-RIB-In of r2 (stored routes are kept)."
    output = r1.vtysh_cmd(
        "show bgp ipv4 vpn neighbors {} received-routes json".format(R2)
    )
    return None if RED_NET in output else "r2 has not sent {} again".format(RED_NET)


def connections(r1):
    "How many sessions to r2 r1 has established so far."
    output = json.loads(r1.vtysh_cmd("show bgp neighbors {} json".format(R2)))
    return output.get(R2, {}).get("connectionsEstablished", 0)


def fresh_session(r1):
    """
    The cold start of the configuration: a new session to r2, its routes
    received anew (the decision on them is then the one under test). The
    session is new when r1's count of established sessions to r2 went
    up, an Established state alone may be the old session's.
    """
    before = connections(r1)
    r1.vtysh_cmd("clear bgp {}".format(R2))

    def new_session():
        if connections(r1) <= before:
            return "r1 has no new session to r2, {} established".format(before)
        return established(r1)

    expect(new_session, "r1's session to r2 again")
    expect(functools.partial(received, r1), "r2's route received again")


def test_start():
    "r2's path admitted, BLUE has RED's route through it."
    r1, _ = routers()
    expect(admitted(r1), "the reflected route at the start")


def eligibility_round(r1, what):
    "RED exports 65001:102, then 65001:101 again."
    export_rts(r1, "RED", ["65001:102"])
    expect(rejected(r1), "{}: no VRF exports 65001:101".format(what))
    fresh_session(r1)
    expect(rejected(r1), "{}: a fresh session, no VRF exports 65001:101".format(what))

    export_rts(r1, "RED", ["65001:101"])
    expect(admitted(r1), "{}: RED exports 65001:101 again".format(what))


def test_loss_of_eligibility():
    """
    The replay of the stored route finds the path accept-own
    stored, and the admission that rejects it now removes it with its
    import, as a fresh session does.
    """
    r1, _ = routers()
    eligibility_round(r1, "retain-all")


def test_loss_of_eligibility_no_retain():
    "The same without retain-all (BLUE's import keeps the interest)."
    r1, _ = routers()
    retain_all(r1, False)
    expect(admitted(r1), "no retain-all")
    eligibility_round(r1, "no retain-all")
    retain_all(r1, True)


def static_network(on):
    "The VPN network STATIC of r1's default instance, label 109 (on) or none."
    r1, _ = routers()
    rd_admin, rd_number = STATIC_RD.split(":")
    if on:
        bgp_merge(
            r1,
            "default",
            {
                "address-family": {
                    "ipv4-vpn": {
                        "network": {
                            "rd-as2": [
                                {
                                    "administrator": int(rd_admin),
                                    "assigned-number": int(rd_number),
                                    "prefix": STATIC_NET,
                                    "label": 109,
                                }
                            ]
                        }
                    }
                }
            },
        )
    else:
        bgp_remove(
            r1,
            "default",
            "/address-family/ipv4-vpn/network/rd-as2"
            "[administrator='{}'][assigned-number='{}'][prefix='{}']".format(
                rd_admin, rd_number, STATIC_NET
            ),
        )


def test_rd_of_the_importer():
    """
    BLUE takes the RD a reflected route carries: the route is
    excluded from BLUE at once, as at a fresh session. Its RD removed, BLUE
    imports the route again, also after a fresh session (the exclusion
    reads the RD BLUE has, not bytes left behind). The route is a VPN
    network of r1 under an RD no VRF exports with, as no two instances
    export with one RD.
    """
    r1, _ = routers()
    static_network(True)
    expect(admitted(r1, STATIC), "the reflected VPN network")

    leaking(r1, "BLUE", {"export-route-distinguisher": rd(STATIC_RD)})
    expect(not_in_blue(r1, STATIC), "BLUE with the RD the route carries")
    expect(admitted(r1), "RED's route with BLUE under another RD")
    fresh_session(r1)
    expect(not_in_blue(r1, STATIC), "a fresh session, BLUE with the route's RD")

    leaking_remove(r1, "BLUE", "export-route-distinguisher")
    expect(admitted(r1, STATIC), "BLUE without an RD")
    fresh_session(r1)
    expect(admitted(r1, STATIC), "a fresh session, BLUE without an RD")

    leaking(r1, "BLUE", {"export-route-distinguisher": rd("65001:2")})
    expect(admitted(r1, STATIC), "BLUE with its RD again")

    static_network(False)
    expect(admitted(r1), "RED's route without the VPN network")


def refreshes(r2):
    "The ROUTE-REFRESH messages r2 received from r1."
    output = json.loads(r2.vtysh_cmd("show bgp neighbors {} json".format(R1)))
    return output.get(R1, {}).get("messageStats", {}).get("routeRefreshRecv", 0)


def r2_has(r2, prefix):
    output = json.loads(
        r2.vtysh_cmd("show bgp ipv4 vpn rd {} {} json".format(RED_RD, prefix))
    )
    return (
        None if output.get(RED_RD, {}).get("paths") else "{} not at r2".format(prefix)
    )


def network(r1, prefix):
    "RED originates prefix."
    bgp_merge(
        r1,
        "RED",
        {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}},
    )


def test_one_refresh():
    """
    Without stored routes and without retain-all, the route-target
    65001:202 for import and export on BLUE (an importing VRF), in one
    commit, changes its import, whose install asks the
    VPN peers again, and the export route-targets of a VRF, which accept-own
    reads: one ROUTE-REFRESH reaches r2, not two. A new network of RED that
    reaches r2 afterwards shows that what the command sent has arrived.
    """
    r1, r2 = routers()
    bgp_merge(
        r1,
        "default",
        {
            "neighbor": [
                {
                    "address": R2,
                    "address-family": {"ipv4-vpn": {"keep-pre-policy-routes": False}},
                }
            ]
        },
    )
    retain_all(r1, False)
    expect(admitted(r1), "no stored routes, no retain-all")
    network(r1, "10.10.8.0/24")
    expect(functools.partial(r2_has, r2, "10.10.8.0/24"), "the first barrier at r2")

    before = refreshes(r2)
    route_targets = rts(["65001:202"])
    leaking(
        r1,
        "BLUE",
        {"import-route-target": route_targets, "export-route-target": route_targets},
    )

    def one_more():
        return None if refreshes(r2) > before else "no ROUTE-REFRESH at r2"

    expect(one_more, "the ROUTE-REFRESH of the route-target commit")
    network(r1, "10.10.9.0/24")
    expect(functools.partial(r2_has, r2, "10.10.9.0/24"), "the second barrier at r2")
    got = refreshes(r2) - before
    assert got == 1, "r2 received {} ROUTE-REFRESHes for one commit".format(got)


if __name__ == "__main__":
    args = ["-s"] + os.sys.argv[1:]
    os.sys.exit(pytest.main(args))
