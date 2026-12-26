# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The flood entries of a VNI on leaf1's VXLAN device: one for each leaf that has
the VNI and wants its broadcast. test_* are the cases for both forms of the
device.
"""

from contextlib import contextmanager

from fdb_rows_cases import segments_are_known
from fdb_rows_common import FEW, LO, expect, rows, run, source, stays
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edits_ok

# the start of zebra, and some time for what comes behind it
START = 120
LOOK = 30

ZERO = "00:00:00:00:00:00"


def flooded_to(leaf, vni, device, wanted):
    "A check: broadcast of the VNI goes to these leaves, by the kernel's entries."
    want = sorted("%s %s permanent" % (device, LO[name]) for name in wanted)

    def check():
        got = rows(leaf, ZERO, vni, device)["device"]
        return None if got == want else "flooded to %s, not %s" % (got, want)

    return check


def named(leaf, vni, wanted):
    "A check: zebra has these leaves as VTEPs of the VNI."
    want = sorted(LO[name] for name in wanted)

    def check():
        out = leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True) or {}
        got = sorted(v["ip"] for v in out.get("remoteVteps") or [])
        return None if got == want else "zebra has the VTEPs %s" % got

    return check


@contextmanager
def zebra_away(tgen):
    "zebra of leaf1 is killed, and starts behind what is done meanwhile."
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    try:
        yield
    finally:
        start_router_daemons(tgen, "leaf1", ["zebra"])


def floods(leaf, mode):
    "The flooding mode of the VNI 300 on leaf."
    evpn = {"name": "dc", "evpn": {"flooding": mode}}
    bd = {"name": "bd300", "domain": [evpn]}
    content = {"frr-services:services": {"vpls": [bd]}}
    edits_ok(leaf, [("merge", "/frr-services:services", content)])


def test_a_refused_entry(leaves):
    """The device of the VNI 300 has no room for the flood entry when it is wanted:
    another program's MACs are in its table. They go, and broadcast goes to both
    leaves."""
    leaf1, _, _ = leaves
    names = ("leaf2", "leaf3")
    both = flooded_to(leaf1, 300, "vxlan300", names)
    macs = ["00:00:5e:00:58:%02x" % n for n in range(FEW)]
    row = "dev vxlan300 dst %s self%s" % (LO["leaf3"], source(leaf1, "vxlan300", 300))
    expect(named(leaf1, 300, names), "zebra has both leaves", 60)
    expect(both, "the entries to both leaves", 60)
    try:
        floods(leaf1, "disable")
        expect(flooded_to(leaf1, 300, "vxlan300", ()), "no flooding")
        run(leaf1, *["bridge fdb append %s %s static" % (mac, row) for mac in macs])
        floods(leaf1, "head-end-replication")
        stays(flooded_to(leaf1, 300, "vxlan300", ()), "no room", 3)
    finally:
        run(leaf1, *["bridge fdb del %s %s" % (mac, row) for mac in macs])
    # zebra asks again every 10 s
    topotest.expect_within(both, None, 12, "the entries to both leaves, with room")


def test_flood_entries_over_a_start(tgen, leaves, device):
    "zebra is killed and starts, bgpd stays: broadcast goes to both all the time."
    leaf1, _, _ = leaves
    names = ("leaf2", "leaf3")
    both = flooded_to(leaf1, 100, device, names)
    expect(named(leaf1, 100, names), "zebra has both leaves", 60)
    expect(both, "the entries to both leaves", 60)
    with zebra_away(tgen):
        pass
    stays(both, "the entries to both leaves", 10)
    segments_are_known(leaf1)


def test_a_leaf_that_left_meanwhile(tgen, leaves, device):
    """zebra is killed, leaf3 leaves, zebra starts without -K. Broadcast goes to
    leaf3 no more when the start is over."""
    leaf1, _, _ = leaves
    names = ("leaf2", "leaf3")
    both = flooded_to(leaf1, 100, device, names)
    expect(named(leaf1, 100, names), "zebra has both leaves", 60)
    expect(both, "the entries to both leaves", 60)

    def no_route():
        "bgpd of leaf1 has no route of leaf3's."
        out = leaf1.vtysh_cmd("show bgp l2vpn evpn route type 3 json", isjson=True)
        return "leaf1 has a route of leaf3" if LO["leaf3"] in str(out) else None

    assert no_route(), "leaf1 has no route of leaf3 before"
    try:
        with zebra_away(tgen):
            kill_router_daemons(tgen, "leaf3", ["bgpd"], save_config=False)
            expect(no_route, "leaf1 without leaf3", 60)
        expect(named(leaf1, 100, ("leaf2",)), "leaf2 alone has the VNI", 60)
        topotest.expect_within(
            flooded_to(leaf1, 100, device, ("leaf2",)),
            None,
            START + LOOK,
            "the entry to leaf3 goes",
        )
    finally:
        start_router_daemons(tgen, "leaf3", ["bgpd"])
    expect(both, "the entries to both leaves again", 60)
