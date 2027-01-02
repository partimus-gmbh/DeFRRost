#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A cleanup of the VPN export and its labels is decided by what
was published (the VPN path that exists, the label zebra was told), not by
whether the object could be published now.

r1 is a PE: RED has 10.10.1.0/24 with RD 65001:1, BLUE 10.20.1.0/24 with RD
65001:2 and the default instance its loopback 192.0.2.1/32 with RD 65001:9.
None of them is exported at the start. r2 is
the VPN peer. Each promise is observed apart: r1's VPN table, r2, and r1's
zebra (its label manager and the MPLS table, the latter only where the
kernel has MPLS).

The tests run in this order, each from and back to the start state:

- The default instance exports 192.0.2.1/32 with the manual
  label 1061. zebra stops (the reservation of 1061 goes with it), the
  export ends while it is away, zebra comes back and the range is
  held again: the route is in neither r1's VPN table nor at r2, and no
  forwarding entry of 1061 exists, as a start with export off has none.
- The default instance exports with the label 1062; a view is
  made and ended: zebra still forwards 1062 into the default VRF (lo), r1
  still sends 1062. A later VRF label of BLUE orders the check behind the
  end of the view in zebra.
"""

import functools
import json
import os

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.staticd,
]

CWD = os.path.dirname(os.path.realpath(__file__))

IMPLICIT_NULL = 3
RED_RD = "65001:1"
BLUE_RD = "65001:2"
BASE_RD = "65001:9"
RED4 = "10.10.1.0/24"
BLUE4 = "10.20.1.0/24"
BASE4 = "192.0.2.1/32"

BLUE, BASE = "BLUE", "default"
VIEWS = "/frr-bgp:bgp"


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
        ("BLUE", 20, "blue0", "10.20.1.1/24"),
    ]:
        r1.run("ip link add {} type vrf table {}".format(vrf, table))
        r1.run("ip link set {} up".format(vrf))
        r1.run("ip link add {} type dummy".format(dev))
        r1.run("ip link set {} master {}".format(dev, vrf))
        r1.run("ip link set {} up".format(dev))
        r1.run("ip address add {} dev {}".format(address, dev))

    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/label_owner_frr.conf"),
        daemons=["zebra", "staticd", ("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "r2/labels_frr.conf"),
        daemons=["zebra", ("bgpd", "--model")],
    )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(func, what, count=60):
    "Wait for func to answer None, else fail with what."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def leaking(vrf, afi="ipv4"):
    return vrf_xpath(
        vrf, "/frr-bgp:bgp/address-family/{}-unicast/vpn-leaking".format(afi)
    )


def exported(vrf, label, afi="ipv4"):
    "The edit that exports the unicast family afi of vrf with label (a number, auto)."
    data = {"export-label": label, "export-to-vpn": True}
    return "merge", leaking(vrf, afi), {"frr-bgp:vpn-leaking": data}


def label_kept(vrf, afi="ipv4"):
    "The edit that ends the export and keeps its label."
    return "delete", leaking(vrf, afi) + "/export-to-vpn", None


def not_exported(vrf, afi="ipv4"):
    "The edits that end the export and take its label away."
    return [
        label_kept(vrf, afi),
        ("delete", leaking(vrf, afi) + "/export-label", None),
    ]


def vpn_paths(router, rd, prefix):
    "The paths of prefix under rd in the IPv4 VPN table of router (bgpd's)."
    output = json.loads(
        router.vtysh_cmd(
            "show bgp ipv4 vpn rd {} {} json".format(rd, prefix), daemon="bgpd"
        )
    )
    return output.get(rd, {}).get("paths", [])


def vpn_labels(router, rd, prefix, labels):
    """
    prefix under rd at router: one path with exactly the labels given (a
    list); absent where labels is None; one path with one label other than
    implicit null where labels is "one".
    """
    paths = vpn_paths(router, rd, prefix)
    if labels is None:
        return "{} {} still there: {}".format(rd, prefix, paths) if paths else None
    if len(paths) != 1:
        return "{} paths of {} {}: {}".format(len(paths), rd, prefix, paths)
    got = paths[0].get("remoteLabels", [])
    if labels == "one":
        if len(got) != 1 or got[0] == IMPLICIT_NULL:
            return "labels {} where one assigned label was due".format(got)
        return None
    if got != labels:
        return "labels {} where {} were due".format(got, labels)
    return None


def chunk_held(router, label, held):
    "bgp holds the range of label in router's label manager (held), or does not."
    output = json.loads(router.vtysh_cmd("show debugging label-table json"))
    chunk = None
    for each in output.get("chunks", []):
        if (
            each.get("protocol") == "bgp"
            and each.get("start") == label
            and each.get("end") == label
        ):
            chunk = each
    if held and not chunk:
        return "no bgp chunk [{}/{}]".format(label, label)
    if not held and chunk:
        return "bgp still holds [{}/{}]: {}".format(label, label, chunk)
    return None


def has_mpls(router):
    return (
        router.run("test -e /proc/sys/net/mpls/conf/lo/input && echo yes").strip()
        == "yes"
    )


def mpls_interfaces(router, label, interfaces):
    """
    zebra's forwarding entry of label has exactly the BGP next hops out of
    interfaces (a list, [] for no entry of BGP).
    """
    text = router.vtysh_cmd("show mpls table {} json".format(label)).strip()
    output = json.loads(text) if text else {}
    got = sorted(
        nexthop.get("interface")
        for nexthop in output.get("nexthops", [])
        if nexthop.get("type") == "BGP"
    )
    if got != sorted(interfaces):
        return "label {} forwards to {} where {} was due: {}".format(
            label, got, interfaces, output
        )
    return None


def expect_mpls(router, label, interfaces, what):
    if has_mpls(router):
        expect(functools.partial(mpls_interfaces, router, label, interfaces), what)


def label_export(router, vrf):
    "The labelExport object of IPv4 of the route-leak show of vrf (None: the default)."
    cmd = "show bgp{} ipv4 unicast route-leak json".format(
        " vrf {}".format(vrf) if vrf else ""
    )
    return json.loads(router.vtysh_cmd(cmd, daemon="bgpd")).get("labelExport", {})


def label_export_is(router, vrf, want):
    got = label_export(router, vrf)
    for key, value in want.items():
        if got.get(key) != value:
            return "{} is {!r} where {!r} was due: {}".format(
                key, got.get(key), value, got
            )
    return None


def zebra_back(router):
    """
    Start router's zebra again without "vtysh -f frr.conf": zebra takes
    its configuration from mgmtd, and bgpd keeps what the test gave it.
    """
    error = router.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "{}: starting zebra: {}".format(router.name, error)


def view_listed(router, present):
    listed = "V1 (AS65010)" in router.vtysh_cmd("show bgp views", daemon="bgpd")
    if listed == present:
        return None
    return "view V1 {}".format("missing" if present else "still there")


def start_state(r1, r2):
    "No instance exports: neither r1 nor r2 has a VPN route."
    for rd, prefix in [(RED_RD, RED4), (BLUE_RD, BLUE4), (BASE_RD, BASE4)]:
        for router in (r1, r2):
            expect(
                functools.partial(vpn_labels, router, rd, prefix, None),
                "no {} {} at {}".format(rd, prefix, router.name),
            )


def session_up(router):
    output = json.loads(router.vtysh_cmd("show bgp neighbors 10.0.12.1 json"))
    expected = {"10.0.12.1": {"bgpState": "Established"}}
    return topotest.json_cmp(output, expected)


def test_start():
    "The start state: the session to r2 is up, nothing is exported."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    expect(functools.partial(session_up, r2), "the session of r2")
    start_state(tgen.gears["r1"], r2)


def test_export_off_while_zebra_away():
    "Export off while the manual label has no reservation withdraws."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(r1, *exported(BASE, 1061))
    for router in (r1, r2):
        expect(
            functools.partial(vpn_labels, router, BASE_RD, BASE4, [1061]),
            "the default instance's route at {} with 1061".format(router.name),
        )
    expect_mpls(r1, 1061, ["lo"], "the forwarding entry of 1061")

    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    # bgpd took the disconnection: the reservation of 1061 is gone
    expect(
        functools.partial(
            label_export_is,
            r1,
            None,
            {"labelReserved": False, "exportWaitingFor": "labelRegistration"},
        ),
        "the default instance waiting for its range",
    )
    edit_ok(r1, *label_kept(BASE))
    for router in (r1, r2):
        expect(
            functools.partial(vpn_labels, router, BASE_RD, BASE4, None),
            "the default instance's route gone at {} while zebra is away".format(
                router.name
            ),
        )

    zebra_back(r1)
    expect(functools.partial(chunk_held, r1, 1061, True), "the range of 1061 again")
    for router in (r1, r2):
        assert (
            vpn_labels(router, BASE_RD, BASE4, None) is None
        ), "the default instance's route back at {} with export off".format(router.name)
    expect_mpls(r1, 1061, [], "no forwarding entry of 1061 with export off")

    # the label works: the export on gives the route with it
    edit_ok(r1, *exported(BASE, 1061))
    expect(
        functools.partial(vpn_labels, r2, BASE_RD, BASE4, [1061]),
        "the default instance's route at r2 with 1061 again",
    )
    edits_ok(r1, not_exported(BASE))
    expect(functools.partial(chunk_held, r1, 1061, False), "the range given back")
    start_state(r1, r2)


def test_view_end_keeps_the_default_label():
    "The end of a view takes nothing of the default instance's label."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(r1, *exported(BASE, 1062))
    expect(
        functools.partial(vpn_labels, r2, BASE_RD, BASE4, [1062]),
        "the default instance's route at r2 with 1062",
    )
    expect(
        functools.partial(label_export_is, r1, None, {"labelInZebra": 1062}),
        "1062 in zebra for the default instance",
    )
    expect_mpls(r1, 1062, ["lo"], "1062 forwarding into the default VRF")

    view = {"name": "V1", "autonomous-system": 65010, "router-id": "192.0.2.10"}
    edit_ok(r1, "merge", VIEWS, {"frr-bgp:bgp": {"view": [view]}})
    expect(functools.partial(view_listed, r1, True), "the view made")
    edit_ok(r1, "delete", VIEWS + "/view[name='V1']")
    expect(functools.partial(view_listed, r1, False), "the view ended")

    # a VRF label sent after the end of the view: zebra has seen both
    edit_ok(r1, *exported(BLUE, 1063))
    expect_mpls(r1, 1063, ["BLUE"], "1063 forwarding into BLUE")
    if has_mpls(r1):
        assert (
            mpls_interfaces(r1, 1062, ["lo"]) is None
        ), "the end of the view took 1062 out of zebra"
    assert (
        label_export_is(r1, None, {"labelInZebra": 1062}) is None
    ), "the default instance no longer counts 1062 as installed"
    assert (
        vpn_labels(r2, BASE_RD, BASE4, [1062]) is None
    ), "the default instance's route at r2 lost 1062"

    edits_ok(r1, not_exported(BLUE))
    edits_ok(r1, not_exported(BASE))
    expect(functools.partial(chunk_held, r1, 1062, False), "1062 given back")
    expect(functools.partial(chunk_held, r1, 1063, False), "1063 given back")
    expect_mpls(r1, 1062, [], "no forwarding entry of 1062")
    start_state(r1, r2)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
