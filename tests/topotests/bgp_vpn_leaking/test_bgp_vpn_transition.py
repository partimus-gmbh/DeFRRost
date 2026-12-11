#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The leak transition of bgpd.

r1 is a PE: RED exports 10.10.1.0/24 with RD 65001:1, route-target
65001:101 and an automatic label; GREEN (route-targets 65001:301 65001:302,
10.30.1.0/24) and ORANGE (65001:302 65001:303, 10.40.1.0/24) export
nothing to the VPN and are sources for BLUE's import from VRFs; GOLD imports
GREEN as well (the control that keeps GREEN a source). r2 is the
VPN peer, where the exports are seen. Each test states what r2 and r1's
tables must hold and what they must not hold.

A test that must show that nothing was withdrawn first makes a change that
r2 sees (a new network in RED) and waits for it: what the command before it
did has reached r2 by then.
"""

import functools
import json
import os

import pytest
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok

os.sys.path.append(os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from leaking_lib import bgp_merge, leaking, leaking_remove, rd

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

RD = "65001:1"
RED_NET = "10.10.1.0/24"
GREEN_NET = "10.30.1.0/24"
ORANGE_NET = "10.40.1.0/24"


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
    for vrf, table, dev, address in [
        ("RED", 10, "red0", "10.10.1.1/24"),
        ("GREEN", 30, "green0", "10.30.1.1/24"),
        ("ORANGE", 40, "orange0", "10.40.1.1/24"),
        ("BLUE", 20, None, None),
        ("GOLD", 50, None, None),
    ]:
        r1.run("ip link add {} type vrf table {}".format(vrf, table))
        r1.run("ip link set {} up".format(vrf))
        if not dev:
            continue
        r1.run("ip link add {} type dummy".format(dev))
        r1.run("ip link set {} master {}".format(dev, vrf))
        r1.run("ip link set {} up".format(dev))
        r1.run("ip address add {} dev {}".format(address, dev))

    for rname in ["r1", "r2"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/transition_frr.conf".format(rname))
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(func, what, count=60):
    "Wait for func to answer None, else fail with what."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def vpn_paths(router, rd, prefix):
    "The paths of prefix under rd in the VPN table of router ([] when none)."
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 vpn rd {} {} json".format(rd, prefix))
    )
    return output.get(rd, {}).get("paths", [])


def vpn_has(router, rd, prefix):
    paths = vpn_paths(router, rd, prefix)
    return (
        None if len(paths) == 1 else "{} paths of {} {}".format(len(paths), rd, prefix)
    )


def vpn_lacks(router, rd, prefix):
    paths = vpn_paths(router, rd, prefix)
    return "{} {} still there".format(rd, prefix) if paths else None


def vpn_prefix_nowhere(router, prefix):
    "No RD of router's VPN table holds prefix."
    output = json.loads(router.vtysh_cmd("show bgp ipv4 vpn json"))
    for each, routes in output.get("routes", {}).get("routeDistinguishers", {}).items():
        if prefix in routes:
            return "{} under {}".format(prefix, each)
    return None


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


def vrf_lacks(router, vrf, prefix):
    return "{} in {}".format(prefix, vrf) if prefix in vrf_routes(router, vrf) else None


def barrier(r1, r2, prefix):
    "A new network of RED reaches r2: what r1 did before has reached r2."
    bgp_merge(
        r1,
        "RED",
        {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}},
    )
    expect(functools.partial(vpn_has, r2, RD, prefix), "{} at r2".format(prefix))


def setup_routers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"]


def test_start():
    "RED's route at r2, GREEN's and ORANGE's nowhere outside r1."
    r1, r2 = setup_routers()
    expect(functools.partial(vpn_has, r2, RD, RED_NET), "RED's route at r2")
    for prefix in [GREEN_NET, ORANGE_NET]:
        assert vpn_prefix_nowhere(r2, prefix) is None


def test_same_rd_again():
    "RED's RD given again with the value it has withdraws nothing: r2 keeps RED's route."
    r1, r2 = setup_routers()
    leaking(r1, "RED", {"export-route-distinguisher": rd(RD)})
    barrier(r1, r2, "10.10.9.0/24")
    assert vpn_has(r2, RD, RED_NET) is None, "RED's route withdrawn at r2"


def test_route_map_defined_then_bound_and_removed():
    """
    A route-map that permits everything bound to RED's export, then its
    binding removed: r2 keeps RED's route throughout. (A binding of a
    route-map that does not exist is refused by the model.)
    """
    r1, r2 = setup_routers()
    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {"name": "G1LATE", "entry": [{"sequence": 10, "action": "permit"}]}
                ]
            }
        },
    )
    leaking(r1, "RED", {"export-route-map": "G1LATE"})
    barrier(r1, r2, "10.10.9.1/32")
    assert vpn_has(r2, RD, RED_NET) is None, "RED's route withdrawn with G1LATE"
    leaking_remove(r1, "RED", "export-route-map")
    barrier(r1, r2, "10.10.8.0/24")
    assert vpn_has(r2, RD, RED_NET) is None


@pytest.mark.skip(
    reason="its subject is the refusal text of the classic import vrf command"
)
def test_import_of_an_exporting_vrf_refused():
    "`import vrf RED` in BLUE while RED exports: refused, RED still at r2."
    r1, r2 = setup_routers()
    output = r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001 vrf BLUE\n"
        " address-family ipv4 unicast\n  import vrf RED"
    )
    assert "Please unconfigure vpn commands of vrf RED" in output, output
    running = r1.vtysh_cmd("show running-config bgpd")
    assert "import vrf RED" not in running, running
    barrier(r1, r2, "10.10.7.0/24")
    assert vpn_has(r2, RD, RED_NET) is None
    assert vrf_lacks(r1, "BLUE", RED_NET) is None


def test_unimport_of_one_of_two_sources():
    """
    BLUE imports GREEN and ORANGE, which share 65001:302; `no import
    vrf GREEN`: BLUE has ORANGE's route and none of GREEN's. Neither is at
    r2 (VRF-to-VRF routes do not leave r1).

    GOLD imports GREEN too, so GREEN
    stays a source and its route stays in r1's VPN table with 65001:302,
    which BLUE still imports for ORANGE. A named import takes the routes of
    the instances it names: GREEN's route does not come back into BLUE.
    Without GOLD, GREEN's VPN copy went with its last importer and the test
    passed on the defect.
    """
    r1, r2 = setup_routers()
    expect(
        functools.partial(vrf_has, r1, "GOLD", GREEN_NET),
        "GREEN's route imported into GOLD",
    )
    leaking(
        r1,
        "BLUE",
        {"import-from-instance": [{"instance": "GREEN"}, {"instance": "ORANGE"}]},
    )
    for prefix in [GREEN_NET, ORANGE_NET]:
        expect(
            functools.partial(vrf_has, r1, "BLUE", prefix),
            "{} imported into BLUE".format(prefix),
        )

    leaking_remove(r1, "BLUE", "import-from-instance[instance='GREEN']")
    expect(
        functools.partial(vrf_lacks, r1, "BLUE", GREEN_NET),
        "GREEN's route gone from BLUE",
    )
    assert vrf_has(r1, "BLUE", ORANGE_NET) is None, "ORANGE's route left BLUE"
    barrier(r1, r2, "10.10.6.0/24")
    for prefix in [GREEN_NET, ORANGE_NET]:
        assert vpn_prefix_nowhere(r2, prefix) is None
    # the control: GREEN is still a source, and BLUE did not take it back
    assert vrf_has(r1, "GOLD", GREEN_NET) is None, "GREEN's route left GOLD"
    assert vrf_lacks(r1, "BLUE", GREEN_NET) is None, "GREEN's route back in BLUE"

    leaking_remove(r1, "BLUE", "import-from-instance[instance='ORANGE']")
    expect(
        functools.partial(vrf_lacks, r1, "BLUE", ORANGE_NET),
        "ORANGE's route gone from BLUE",
    )


if __name__ == "__main__":
    args = ["-s"] + os.sys.argv[1:]
    os.sys.exit(pytest.main(args))
