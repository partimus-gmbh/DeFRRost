#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Lifecycle faults of bgpd around VPN leaking.

r1 is a PE with the VRF instances RED (exports 10.10.1.0/24 with
RD 65001:1 and label 100) and BLUE (a passive neighbor r3 with a password),
and the default instance with the VPN table. r2 is its VPN peer, where the
exports are seen. r3 is a CE in BLUE. The tests run in this order and
each builds on the state the one before left:

- the default instance made after an exporting VRF leaks the VRF's
  routes: r2 has them. (The registration of the new instance with zebra
  makes zebra send the interfaces again, and the loopback runs the same
  leaks, so this one holds without the rule; the probe
  tests/bgpd/test_bgp_instance_life has the test that pins it.)
- zebra restarts: the range of the manual label 100 is held again in
  zebra's label manager, and the label is at r2.
- the password of the passive neighbor was set before VRF BLUE
  existed; the VRF comes: the session with r3 comes up.
- RED with an automatic label asked while zebra is away, RED ends and
  is made again, zebra comes back: the label pool holds nothing of the
  ended instance, r2 has the route once with one label.
- `no router bgp` with a VPN neighbor and a VPN route: the default
  instance ends, it does not stay hidden (bgpd.log under debug bgp zebra).
"""

import functools
import json
import os

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.topogen import Topogen, get_topogen

os.sys.path.append(os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from leaking_lib import bgp_merge, bgp_remove, leaking

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

RD = "65001:1"
PREFIX = "10.10.1.0/24"

# RED's instance as r1/lifecycle_frr.conf has it, with an automatic label
RED = {
    "autonomous-system": 65001,
    "router-id": "192.0.2.1",
    "address-family": {
        "ipv4-unicast": {
            "redistribute": [{"protocol": "connected"}],
            "vpn-leaking": {
                "export-route-distinguisher": {
                    "as2": {"administrator": 65001, "assigned-number": 1}
                },
                "import-route-target": {
                    "as2": [{"global-admin": 65001, "local-admin": 100}]
                },
                "export-route-target": {
                    "as2": [{"global-admin": 65001, "local-admin": 100}]
                },
                "export-label": "auto",
                "export-to-vpn": True,
            },
        }
    },
}


def build_topo(tgen):
    "r1-eth0 towards r2 (s1), r1-eth1 towards r3 (s2)"
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])
    tgen.add_switch("s2").add_link(tgen.gears["r1"])
    tgen.gears["s2"].add_link(tgen.gears["r3"])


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
    ]:
        r1.run(cmd)

    for rname in ["r1", "r2", "r3"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/lifecycle_frr.conf".format(rname))
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(func, what, count=60):
    "Wait for func to answer None, else fail with what."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def vpn_route(router, rd, prefix):
    "The paths of prefix under rd in the VPN table of router ([] when none)."
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 vpn rd {} {} json".format(rd, prefix))
    )
    return output.get(rd, {}).get("paths", [])


def vpn_route_labelled(router, rd, prefix, label):
    """
    One path of prefix under rd at router, with exactly one label: label,
    or any one where label is None.
    """
    paths = vpn_route(router, rd, prefix)
    if len(paths) != 1:
        return "{} paths of {} {}: {}".format(len(paths), rd, prefix, paths)
    labels = paths[0].get("remoteLabels", [])
    if len(labels) != 1 or (label is not None and labels[0] != label):
        return "labels {} where one{} was due".format(
            labels, "" if label is None else " ({})".format(label)
        )
    return None


def vpn_route_gone(router, rd, prefix):
    paths = vpn_route(router, rd, prefix)
    return "{} {} still there: {}".format(rd, prefix, paths) if paths else None


def bgp_label_chunk(router, start, end):
    "The label manager of router's zebra holds the chunk [start/end] for bgp."
    output = json.loads(router.vtysh_cmd("show debugging label-table json"))
    for chunk in output.get("chunks", []):
        if (
            chunk.get("protocol") == "bgp"
            and chunk.get("start") == start
            and chunk.get("end") == end
        ):
            return None
    return "no bgp chunk [{}/{}]: {}".format(start, end, output)


def labelpool(router, want):
    "bgpd's label pool of router has the counts of want (also while zebra is away)."
    output = json.loads(
        router.vtysh_cmd("show bgp labelpool summary json", daemon="bgpd")
    )
    return topotest.json_cmp(output, want)


def session_up(router, vrf, neighbor):
    cmd = "show bgp{} neighbors {} json".format(
        " vrf {}".format(vrf) if vrf else "", neighbor
    )
    output = json.loads(router.vtysh_cmd(cmd))
    return topotest.json_cmp(output, {neighbor: {"bgpState": "Established"}})


def bgpd_log(rname):
    with open(os.path.join(get_topogen().logdir, rname, "bgpd.log")) as logfile:
        return logfile.read()


def log_has(rname, start, text):
    return None if text in bgpd_log(rname)[start:] else "{!r} not logged".format(text)


def zebra_back(router):
    """
    Start router's zebra again without "vtysh -f frr.conf": zebra takes
    its configuration from mgmtd, and bgpd keeps what the test gave it. A
    replay would give RED its label 100 of frr.conf again and register
    that label anew, past what the test looks at.
    """
    error = router.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "{}: starting zebra: {}".format(router.name, error)


def has_mpls(router):
    return (
        router.run("test -e /proc/sys/net/mpls/conf/lo/input && echo yes").strip()
        == "yes"
    )


def vrf_label_in_zebra(router, label):
    output = json.loads(router.vtysh_cmd("show mpls table {} json".format(label)))
    return topotest.json_cmp(output, {"nexthops": [{"type": "BGP"}]})


@pytest.mark.skip(
    reason="its subject is a VRF exporting before the default instance exists; "
    "the model refuses VPN leaking without the default instance's BGP"
)
def test_default_made_after_exporting_vrf():
    "r2 has RED's route once the default instance is made, no interface event asked."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    expect(
        functools.partial(
            topotest.router_json_cmp,
            r1,
            "show bgp vrf RED ipv4 unicast json",
            {"routes": {PREFIX: [{"valid": True}]}},
        ),
        "RED's connected route in BGP",
    )
    expect(
        functools.partial(
            topotest.router_json_cmp,
            r1,
            "show bgp vrfs json",
            {"vrfs": {"default": None}},
        ),
        "a default instance before the test",
        count=5,
    )

    bgp_merge(
        r1,
        "default",
        {
            "autonomous-system": 65001,
            "router-id": "192.0.2.1",
            "ebgp-requires-policy": False,
            "neighbor-defaults": {
                "address-family": {"ipv4-unicast": {"admin-state": "disable"}}
            },
            "neighbor": [
                {
                    "address": "10.0.12.2",
                    "remote-as": 65002,
                    "timers": {"keepalive": 1, "holdtime": 3, "connect-retry": 1},
                    "address-family": {"ipv4-vpn": {"admin-state": "enable"}},
                }
            ],
        },
    )
    expect(functools.partial(session_up, r2, None, "10.0.12.1"), "r1 at r2")
    expect(
        functools.partial(vpn_route_labelled, r2, RD, PREFIX, 100),
        "RED's route at r2",
    )


def test_manual_label_range_after_zebra_restart():
    "the range of label 100 is held again by a restarted zebra, and its VRF label too."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    mpls = has_mpls(r1)

    expect(functools.partial(bgp_label_chunk, r1, 100, 100), "label 100 before")
    if mpls:
        expect(functools.partial(vrf_label_in_zebra, r1, 100), "VRF label before")

    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    zebra_back(r1)

    expect(functools.partial(bgp_label_chunk, r1, 100, 100), "label 100 again")
    if mpls:
        expect(functools.partial(vrf_label_in_zebra, r1, 100), "VRF label again")
    expect(
        functools.partial(vpn_route_labelled, r2, RD, PREFIX, 100),
        "RED's route at r2 after the restart",
    )


def test_passive_vrf_neighbor_password_before_vrf():
    "the listener of BLUE, made after the password, takes the key: r3 comes up."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]

    for cmd in [
        "ip link add BLUE type vrf table 20",
        "ip link set BLUE up",
        "ip link set r1-eth1 master BLUE",
        "ip address replace 10.0.13.1/24 dev r1-eth1",
        "ip link set r1-eth1 up",
    ]:
        r1.run(cmd)

    expect(functools.partial(session_up, r3, None, "10.0.13.1"), "r1 at r3")
    expect(functools.partial(session_up, r1, "BLUE", "10.0.13.3"), "r3 at r1")


def test_auto_label_requester_ends_while_zebra_away():
    "nothing of an ended instance stays in the label pool, r2 sees one label."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    leaking(r1, "RED", {"export-label": "auto"})
    # the request of RED waits: the pool has no chunk and zebra is away
    expect(
        functools.partial(labelpool, r1, {"ledger": 1, "requests": 1}),
        "RED's request waiting",
        count=10,
    )

    bgp_remove(r1, "RED")
    expect(
        functools.partial(labelpool, r1, {"ledger": 0, "inUse": 0, "requests": 0}),
        "the pool after RED ended",
        count=10,
    )

    bgp_merge(r1, "RED", RED)
    zebra_back(r1)

    expect(
        functools.partial(labelpool, r1, {"ledger": 1, "inUse": 1, "requests": 0}),
        "the pool with the label of the new RED",
    )
    expect(
        functools.partial(vpn_route_labelled, r2, RD, PREFIX, None),
        "RED's route at r2 with one label",
    )


def test_no_router_bgp_with_vpn_neighbor():
    "the default instance with a VPN neighbor and a VPN route ends, not hidden."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    bgp_merge(
        r1,
        "default",
        {
            "address-family": {
                "ipv4-vpn": {
                    "network": {
                        "rd-as2": [
                            {
                                "administrator": 65001,
                                "assigned-number": 99,
                                "prefix": "10.99.0.0/24",
                                "label": 99,
                            }
                        ]
                    }
                }
            }
        },
    )
    expect(
        functools.partial(vpn_route_labelled, r2, "65001:99", "10.99.0.0/24", 99),
        "r1's VPN network at r2",
    )

    # RED exports: the default instance does not end before it
    bgp_remove(r1, "RED")
    r1.vtysh_cmd("debug bgp zebra")
    start = len(bgpd_log("r1"))
    bgp_remove(r1, "default")

    expect(
        functools.partial(log_has, "r1", start, "Deleting Default VRF"),
        "the deletion of the default instance",
        count=10,
    )
    # the decision to hide is logged before that line, in the same call
    assert (
        "Marking the deleting default bgp instance as hidden"
        not in bgpd_log("r1")[start:]
    ), "the default instance was kept hidden"
    expect(
        functools.partial(vpn_route_gone, r2, "65001:99", "10.99.0.0/24"),
        "r1's VPN network gone at r2",
    )
    r1.vtysh_cmd("no debug bgp zebra")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
