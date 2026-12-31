#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The owner of the VPN export label in bgpd.

r1 is a PE: RED has 10.10.1.0/24 (IPv4) and 2001:db8:10:1::/64 (IPv6) with RD
65001:1, BLUE has 10.20.1.0/24 with RD 65001:2, none of them exported at the
start.
The default instance has RD 65001:9 and its loopback 192.0.2.1/32 staged
for an export. r2 is the VPN peer. Each label promise is observed twice and
apart: the label r2 receives, and what r1's zebra holds, its label manager
(the ranges of the label table) and its forwarding entry (the MPLS table,
only where the kernel has MPLS).

The tests run in this order, each from and back to the start state:

- A range the label manager refuses while zebra stays (a dynamic block
  covers it) is asked for again: RED's and the default instance's exports
  come without a commit once the block goes (the default
  instance with a pending registration).
- An automatic label the pool cannot give (the dynamic block is too
  small): the route-leak show says why RED does not export; the pool asks
  again for its chunk.
- One manual label for both families of RED: one range, the forwarding
  entry kept while one family uses it, both gone after the last.
- The export switched off with the label kept: zebra's forwarding entry
  goes with the export, the range stays.
- A label moved from RED to BLUE and back, in one commit each, in
  the order where the taker asks first: the forwarding entry points to the
  new VRF only.
- An automatic label set by hand to its own number: a manual range of it.
"""

import functools
import json
import os

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
]

CWD = os.path.dirname(os.path.realpath(__file__))

IMPLICIT_NULL = 3
RED_RD = "65001:1"
BLUE_RD = "65001:2"
BASE_RD = "65001:9"
RED4 = "10.10.1.0/24"
RED6 = "2001:db8:10:1::/64"
BLUE4 = "10.20.1.0/24"
BASE4 = "192.0.2.1/32"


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
    for vrf, table, dev, addresses in [
        ("RED", 10, "red0", ["10.10.1.1/24", "2001:db8:10:1::1/64"]),
        ("BLUE", 20, "blue0", ["10.20.1.1/24"]),
    ]:
        r1.run("ip link add {} type vrf table {}".format(vrf, table))
        r1.run("ip link set {} up".format(vrf))
        r1.run("ip link add {} type dummy".format(dev))
        r1.run("ip link set {} master {}".format(dev, vrf))
        r1.run("ip link set {} up".format(dev))
        for address in addresses:
            r1.run("ip address add {} dev {}".format(address, dev))

    for rname in ["r1", "r2"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/labels_frr.conf".format(rname)),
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


RED, BLUE, BASE = "RED", "BLUE", "default"


def vpn_paths(router, afi, rd, prefix):
    "The paths of prefix under rd in the VPN table of router ([] when none)."
    output = json.loads(
        router.vtysh_cmd("show bgp {} vpn rd {} {} json".format(afi, rd, prefix))
    )
    return output.get(rd, {}).get("paths", [])


def vpn_labels(router, afi, rd, prefix, labels):
    """
    prefix under rd at router: one path with exactly the labels given (a
    list); absent where labels is None; one path with one label other than
    implicit null where labels is "one".
    """
    paths = vpn_paths(router, afi, rd, prefix)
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


def vpn_label_of(router, afi, rd, prefix):
    "The one label of prefix under rd at router."
    return vpn_paths(router, afi, rd, prefix)[0]["remoteLabels"][0]


def bgp_chunk(router, label):
    "The chunk [label/label] of bgp in router's label manager, or None."
    output = json.loads(router.vtysh_cmd("show debugging label-table json"))
    for chunk in output.get("chunks", []):
        if (
            chunk.get("protocol") == "bgp"
            and chunk.get("start") == label
            and chunk.get("end") == label
        ):
            return chunk
    return None


def chunk_held(router, label, held):
    "bgp holds the range of label in router's label manager (held), or does not."
    chunk = bgp_chunk(router, label)
    if held and not chunk:
        return "no bgp chunk [{}/{}]".format(label, label)
    if not held and chunk:
        return "bgp still holds [{}/{}]: {}".format(label, label, chunk)
    return None


def no_bgp_chunk(router):
    "bgp holds no chunk in router's label manager."
    output = json.loads(router.vtysh_cmd("show debugging label-table json"))
    held = [c for c in output.get("chunks", []) if c.get("protocol") == "bgp"]
    return "bgp still holds {}".format(held) if held else None


def dynamic_block(router, lower):
    output = json.loads(router.vtysh_cmd("show debugging label-table json"))
    got = output.get("dynamicBlock", {}).get("lowerBound")
    return None if got == lower else "dynamic block from {}".format(got)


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


def label_export(router, vrf, afi):
    "The labelExport object of the route-leak show of vrf (None: the default)."
    cmd = "show bgp{} {} unicast route-leak json".format(
        " vrf {}".format(vrf) if vrf else "", afi
    )
    return json.loads(router.vtysh_cmd(cmd)).get("labelExport", {})


def label_export_is(router, vrf, afi, want):
    got = label_export(router, vrf, afi)
    for key, value in want.items():
        if got.get(key) != value:
            return "{} is {!r} where {!r} was due: {}".format(
                key, got.get(key), value, got
            )
    return None


def vrf_labels_in_pool(router):
    "The entries of VRF labels in the ledger of r1's label pool."
    output = json.loads(
        router.vtysh_cmd("show bgp labelpool ledger json", daemon="bgpd")
    )
    return [entry for entry in output if entry.get("prefix") == "VRF"]


def start_state(r2):
    "No instance exports: r2 has no VPN route."
    for afi, rd, prefix in [
        ("ipv4", RED_RD, RED4),
        ("ipv6", RED_RD, RED6),
        ("ipv4", BLUE_RD, BLUE4),
        ("ipv4", BASE_RD, BASE4),
    ]:
        expect(
            functools.partial(vpn_labels, r2, afi, rd, prefix, None),
            "no {} {} at r2".format(rd, prefix),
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
    start_state(r2)


def test_refused_range_asked_again():
    "A range refused while zebra stays is asked for again, no commit."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(
        r1,
        "merge",
        "/frr-router:router",
        {
            "frr-router:router": {
                "mpls": {"dynamic-label-block": {"start": 1000, "end": 1100}}
            }
        },
    )
    expect(functools.partial(dynamic_block, r1, 1000), "the dynamic block")

    edits_ok(r1, [exported(RED, 1050), exported(BASE, 1051)])
    for vrf in ["RED", None]:
        expect(
            functools.partial(
                label_export_is,
                r1,
                vrf,
                "ipv4",
                {"exportWaitingFor": "labelRegistration", "labelReserved": False},
            ),
            "{} waiting for its range".format(vrf or "the default instance"),
        )
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, None),
        "RED's route not at r2 while its label waits",
    )
    expect(
        functools.partial(vpn_labels, r2, "ipv4", BASE_RD, BASE4, None),
        "the default instance's route not at r2 while its label waits",
    )
    assert chunk_held(r1, 1050, False) is None, "a range in the dynamic block"

    edit_ok(r1, "remove", "/frr-router:router/mpls/dynamic-label-block")
    expect(functools.partial(chunk_held, r1, 1050, True), "RED's range at last")
    expect(functools.partial(chunk_held, r1, 1051, True), "the default's range")
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, [1050]),
        "RED's route at r2 with 1050",
    )
    expect(
        functools.partial(vpn_labels, r2, "ipv4", BASE_RD, BASE4, [1051]),
        "the default instance's route at r2 with 1051",
    )
    expect(
        functools.partial(
            label_export_is,
            r1,
            "RED",
            "ipv4",
            {"exportWaitingFor": "none", "labelReserved": True, "labelInZebra": 1050},
        ),
        "RED exporting",
    )
    expect_mpls(r1, 1050, ["RED"], "RED's forwarding entry")

    edits_ok(r1, not_exported(RED) + not_exported(BASE))
    expect(functools.partial(chunk_held, r1, 1050, False), "RED's range given back")
    expect(functools.partial(chunk_held, r1, 1051, False), "the default's range back")
    expect_mpls(r1, 1050, [], "RED's forwarding entry gone")
    start_state(r2)


def test_auto_label_waits():
    "The pool has no label for RED yet: why nothing is exported."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    # two labels: the pool's chunk of 128 does not fit
    edit_ok(
        r1,
        "merge",
        "/frr-router:router",
        {
            "frr-router:router": {
                "mpls": {"dynamic-label-block": {"start": 2000, "end": 2001}}
            }
        },
    )
    expect(functools.partial(dynamic_block, r1, 2000), "the dynamic block")

    edit_ok(r1, *exported(RED, "auto"))
    expect(
        functools.partial(
            label_export_is,
            r1,
            "RED",
            "ipv4",
            {"labelMode": "auto", "label": "none", "exportWaitingFor": "label"},
        ),
        "RED waiting for its per-VRF label",
    )
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, None),
        "RED's route not at r2 without a label",
    )

    edit_ok(r1, "remove", "/frr-router:router/mpls/dynamic-label-block")
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, "one"),
        "RED's route at r2 once the pool has its chunk",
    )
    expect(
        functools.partial(
            label_export_is,
            r1,
            "RED",
            "ipv4",
            {"exportWaitingFor": "none"},
        ),
        "RED exporting",
    )

    edits_ok(r1, not_exported(RED))
    start_state(r2)
    expect(functools.partial(no_bgp_chunk, r1), "no chunk of bgp left in zebra")


def test_one_range_for_both_families():
    "One manual label of both families, one range, kept to its last user."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(r1, *exported(RED, 100))
    edit_ok(r1, *exported(RED, 100, "ipv6"))
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, [100]),
        "RED's IPv4 route at r2 with 100",
    )
    expect(
        functools.partial(vpn_labels, r2, "ipv6", RED_RD, RED6, [100]),
        "RED's IPv6 route at r2 with 100",
    )
    expect(functools.partial(chunk_held, r1, 100, True), "the range of 100")
    expect_mpls(r1, 100, ["RED"], "the forwarding entry of 100")

    edits_ok(r1, not_exported(RED))
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, None),
        "RED's IPv4 route gone at r2",
    )
    expect(
        functools.partial(vpn_labels, r2, "ipv6", RED_RD, RED6, [100]),
        "RED's IPv6 route still with 100",
    )
    expect(functools.partial(chunk_held, r1, 100, True), "the range kept for IPv6")
    expect_mpls(r1, 100, ["RED"], "the forwarding entry kept for IPv6")

    edits_ok(r1, not_exported(RED, "ipv6"))
    expect(functools.partial(chunk_held, r1, 100, False), "the range given back")
    expect_mpls(r1, 100, [], "the forwarding entry of 100 gone")
    start_state(r2)


def test_export_off_label_kept():
    "The export off with the label kept takes the label out of zebra."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(r1, *exported(RED, 101))
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, [101]),
        "RED's route at r2 with 101",
    )
    expect_mpls(r1, 101, ["RED"], "the forwarding entry of 101")

    edit_ok(r1, *label_kept(RED))
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, None),
        "RED's route gone at r2",
    )
    expect(
        functools.partial(
            label_export_is,
            r1,
            "RED",
            "ipv4",
            {"labelInZebra": "none", "exportWaitingFor": "export"},
        ),
        "no VRF label of RED in zebra",
    )
    expect_mpls(r1, 101, [], "the forwarding entry of 101 gone with the export")
    assert chunk_held(r1, 101, True) is None, "the range of the kept label"

    edit_ok(r1, *exported(RED, 101))
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, [101]),
        "RED's route back at r2 with 101",
    )
    expect_mpls(r1, 101, ["RED"], "the forwarding entry of 101 back")

    edits_ok(r1, not_exported(RED))
    expect(functools.partial(chunk_held, r1, 101, False), "the range given back")
    start_state(r2)


def test_label_moves_between_vrfs():
    "A label moved in one commit forwards into the new VRF only."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(r1, *exported(RED, 102))
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, [102]),
        "RED's route at r2 with 102",
    )
    expect_mpls(r1, 102, ["RED"], "102 forwarding into RED")

    # the taker first: it waits for RED to let the range go
    edits_ok(r1, [exported(BLUE, 102)] + not_exported(RED))
    expect(
        functools.partial(vpn_labels, r2, "ipv4", BLUE_RD, BLUE4, [102]),
        "BLUE's route at r2 with 102",
    )
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, None),
        "RED's route gone at r2",
    )
    expect(functools.partial(chunk_held, r1, 102, True), "the range of 102, BLUE's")
    expect_mpls(r1, 102, ["BLUE"], "102 forwarding into BLUE only")

    # and back, the giver first
    edits_ok(r1, not_exported(BLUE) + [exported(RED, 102)])
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, [102]),
        "RED's route at r2 with 102 again",
    )
    expect(
        functools.partial(vpn_labels, r2, "ipv4", BLUE_RD, BLUE4, None),
        "BLUE's route gone at r2",
    )
    expect_mpls(r1, 102, ["RED"], "102 forwarding into RED only")

    edits_ok(r1, not_exported(RED))
    expect(functools.partial(chunk_held, r1, 102, False), "the range given back")
    start_state(r2)


def test_auto_to_its_own_number():
    "An automatic label set by hand to its number is a manual range."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    edit_ok(r1, *exported(RED, "auto"))
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, "one"),
        "RED's route at r2 with its automatic label",
    )
    label = vpn_label_of(r2, "ipv4", RED_RD, RED4)

    edit_ok(r1, *exported(RED, label))
    expect(
        functools.partial(
            label_export_is,
            r1,
            "RED",
            "ipv4",
            {"labelMode": "manual", "label": label, "labelReserved": True},
        ),
        "RED's label manual",
    )
    expect(functools.partial(chunk_held, r1, label, True), "a range of the label")
    assert (
        bgp_chunk(r1, label).get("dynamic") is False
    ), "the range of the label is not a static one"
    assert vrf_labels_in_pool(r1) == [], "a VRF label left in the pool"
    expect(
        functools.partial(vpn_labels, r2, "ipv4", RED_RD, RED4, [label]),
        "RED's route at r2 with the label",
    )
    expect_mpls(r1, label, ["RED"], "the forwarding entry of the label")

    edits_ok(r1, not_exported(RED))
    expect(functools.partial(chunk_held, r1, label, False), "the range given back")
    start_state(r2)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
