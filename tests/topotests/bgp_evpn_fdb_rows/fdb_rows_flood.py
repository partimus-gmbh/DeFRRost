# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The flood entries of a VNI on leaf1's VXLAN device: one for each leaf that has
the VNI and wants its broadcast. test_* are the cases for both forms of the
device.
"""

import errno
from contextlib import contextmanager

import pytest
from fdb_rows_cases import segments_are_known
from fdb_rows_common import (
    FEW,
    LO,
    VLAN,
    arrive,
    expect,
    fdb,
    map_vni,
    rows,
    run,
    source,
    stays,
    unmap_vni,
)
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, edits_ok

# the start of zebra, and some time for what comes behind it
START = 120
LOOK = 30

ZERO = "00:00:00:00:00:00"


def flooded_to(leaf, vni, device, wanted):
    "A check: broadcast of the VNI goes to these leaves, by the kernel's entries."
    want = sorted("%s %s permanent" % (device, LO[name]) for name in wanted)

    def check():
        # by which flags zebra knows its own says marked()
        found = rows(leaf, ZERO, vni, device)["device"]
        got = [row.replace(" sticky", "") for row in found]
        return None if got == want else "flooded to %s, not %s" % (got, want)

    return check


def marked(leaf, device):
    "A check: each flood entry on the device has the mark of zebra."

    def check():
        entries = [
            row for row in fdb(leaf) if row["mac"] == ZERO and row["ifname"] == device
        ]
        bad = [
            row
            for row in entries
            if not {"sticky", "router"} <= set(row.get("flags", []))
        ]
        return None if entries and not bad else "without the mark: %s" % (bad or "all")

    return check


def named(leaf, vni, wanted):
    "A check: zebra has these leaves as VTEPs of the VNI."
    want = sorted(LO[name] for name in wanted)

    def check():
        out = leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True) or {}
        got = sorted(v["ip"] for v in out.get("remoteVteps") or [])
        return None if got == want else "zebra has the VTEPs %s" % got

    return check


def flood_rows(leaf, vni, wanted):
    "A check: what the show says of the VTEPs' flood entries, state and errno of each."
    want = {LO[name]: state for name, state in wanted.items()}

    def check():
        out = leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True) or {}
        got = {}
        for vtep in out.get("remoteVteps") or []:
            row = vtep.get("floodRow") or {}
            got[vtep["ip"]] = (row.get("state"), row.get("errno"))
        return None if got == want else "the flood entries are %s" % got

    return check


def unknown_entries(leaf, wanted):
    "A check: the entries of which zebra cannot know whose they are."

    def check():
        out = leaf.vtysh_cmd("show evpn json", isjson=True) or {}
        left = (out.get("leftoverRows") or {}).get("floodUnknown") or {}
        got = [
            (row["interface"], row["vni"], row["vtep"])
            for row in left.get("rows") or []
        ]
        right = got == wanted and left.get("count") == len(wanted)
        return None if right else "unknown entries: %s" % left

    return check


@contextmanager
def zebra_away(tgen, load=True):
    """zebra of leaf1 is killed, and starts behind what is done meanwhile. load: with
    leaf1's stored configuration, which brings back what was deleted of it."""
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    try:
        yield
    finally:
        if load:
            start_router_daemons(tgen, "leaf1", ["zebra"])
        else:
            leaf1 = tgen.gears["leaf1"].net
            error = leaf1.startRouterDaemons(["zebra"], replay_config=False)
            assert not error, error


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
        full = ("refused", errno.ENOSPC)
        expect(flood_rows(leaf1, 300, {n: full for n in names}), "the refusal shown")
    finally:
        run(leaf1, *["bridge fdb del %s %s" % (mac, row) for mac in macs])
    # zebra asks again every 10 s
    topotest.expect_within(both, None, 12, "the entries to both leaves, with room")
    stand = {name: ("stands", None) for name in names}
    expect(flood_rows(leaf1, 300, stand), "both stand")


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
    # by another program's append the kernel takes the flags from all of the VNI
    vni = source(leaf1, device, 100)
    row = "dev %s dst %s%s self permanent" % (device, LO["leaf2"], vni)
    run(leaf1, "bridge fdb append %s %s" % (ZERO, row))
    expect(marked(leaf1, device), "the mark is put back")
    segments_are_known(leaf1)


def test_a_leaf_that_left_meanwhile(tgen, leaves, device):
    """zebra is killed, leaf3 leaves, zebra starts without -K. Broadcast goes to
    leaf3 no more when the start is over. The VNI 300 has ceased to flood meanwhile, and
    broadcast of it goes to nobody."""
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
            floods(leaf1, "disable")
        expect(named(leaf1, 100, ("leaf2",)), "leaf2 alone has the VNI", 60)
        topotest.expect_within(
            flooded_to(leaf1, 100, device, ("leaf2",)),
            None,
            START + LOOK,
            "the entry to leaf3 goes",
        )
        # leaf3 has it too, and nobody has named it since
        expect(flooded_to(leaf1, 300, "vxlan300", ()), "no flooding of 300")
    finally:
        floods(leaf1, "head-end-replication")
        start_router_daemons(tgen, "leaf3", ["bgpd"])
    expect(both, "the entries to both leaves again", 60)
    expect(flooded_to(leaf1, 300, "vxlan300", names), "the entries of 300 again", 60)


def broadcast_arrives(leaf1, target, sender):
    "A check: a frame for all of a host of leaf1 in the VLAN of the VNI 300 comes to target."

    def check():
        # five frames, and the one that ends the test's stream
        got = arrive(leaf1, target, "ff:ff:ff:ff:ff:ff", sender, vlan=VLAN[300])
        return None if got == 6 else "%d of 6 frames came to %s" % (got, target.name)

    return check


@pytest.mark.parametrize("both", [False, True], ids=["one-by-one", "at-once"])
def test_the_vni_gets_another_device(leaves, both):
    """The VNI 300 moves to another VXLAN device while zebra and bgpd run. The new one
    floods to both leaves, and the old one, which stays, to nobody. at-once: the new one
    has the VNI's VLAN before the old one loses it, only the filter's VNI follows."""
    leaf1, leaf2, leaf3 = leaves
    names = ("leaf2", "leaf3")
    vlan = VLAN[300]
    expect(flooded_to(leaf1, 300, "vxlan300", names), "the entries to both leaves", 60)
    run(
        leaf1,
        "ip link add vxlan301 type vxlan external vnifilter dstport 4790 local %s"
        " nolearning" % LO["leaf1"],
        "ip link set vxlan301 master br0 addrgenmode none",
        "bridge link set dev vxlan301 vlan_tunnel on learning off",
        "ip link set vxlan301 up",
    )
    there = [
        "bridge vlan add vid %d dev vxlan301" % vlan,
        "bridge vlan add vid %d dev vxlan301 tunnel_info id 300" % vlan,
    ]
    away = [
        "bridge vlan del vid %d dev vxlan300 tunnel_info id 300" % vlan,
        "bridge vlan del vid %d dev vxlan300" % vlan,
    ]
    filters = [
        "bridge vni del dev vxlan300 vni 300",
        "bridge vni add dev vxlan301 vni 300",
    ]
    try:
        run(leaf1, *(there + filters + away if both else away + filters + there))
        expect(flooded_to(leaf1, 300, "vxlan301", names), "the new one's entries", 20)
        expect(flooded_to(leaf1, 300, "vxlan300", ()), "the old one's are gone", 20)
        for target in (leaf2, leaf3):
            check = broadcast_arrives(leaf1, target, "00:00:5e:00:53:71")
            expect(check, "broadcast by the new device", 3)
    finally:
        run(
            leaf1,
            "ip link del vxlan301",
            "bridge vni add dev vxlan300 vni 300",
            "bridge vlan add vid %d dev vxlan300" % vlan,
            "bridge vlan add vid %d dev vxlan300 tunnel_info id 300" % vlan,
        )
    expect(flooded_to(leaf1, 300, "vxlan300", names), "the entries as before", 60)


def device_of(device, vni):
    "leaf1's VXLAN device of the VNI, by the one of the VNI 100."
    return device if device == "vxlan0" and vni != 300 else "vxlan%d" % vni


def test_vnis_that_ended_meanwhile(tgen, leaves, device):
    """zebra is killed. The VNI 300 leaves the configuration and the device of the
    VNI 200 loses it, then zebra starts. No instance has either any more: their
    flood entries, which zebra has written, go when the start is over."""
    leaf1, _, _ = leaves
    names = ("leaf2", "leaf3")
    of_200 = device_of(device, 200)
    ended = ((200, of_200), (300, "vxlan300"))
    for vni, name in ended + ((100, device),):
        expect(named(leaf1, vni, names), "zebra has both leaves for %d" % vni, 60)
        expect(flooded_to(leaf1, vni, name, names), "the entries of %d" % vni, 60)
    bd300 = {"name": "bd300", "domain": [{"name": "dc", "evpn": {"vni": 300}}]}
    try:
        with zebra_away(tgen, load=False):
            edit_ok(leaf1, "delete", "/frr-services:services/vpls[name='bd300']")
            unmap_vni(leaf1, 200, VLAN[200], of_200)

        def left():
            "What is left of the two."
            found = [flooded_to(leaf1, vni, name, ())() for vni, name in ended]
            return [text for text in found if text]

        topotest.expect_within(left, [], START + LOOK, "the entries of both go")
        now = flooded_to(leaf1, 100, device, names)()
        assert now is None, "the entries of the VNI that stays: %s" % now
    finally:
        content = {"frr-services:services": {"vpls": [bd300]}}
        edits_ok(leaf1, [("merge", "/frr-services:services", content)])
        map_vni(leaf1, 200, VLAN[200], of_200)
    for vni, name in ended:
        expect(named(leaf1, vni, names), "zebra has both leaves for %d again" % vni, 60)
        expect(flooded_to(leaf1, vni, name, names), "the entries of %d again" % vni, 60)


def test_evpn_that_ended_meanwhile(tgen, leaves, device):
    """zebra is killed, the domain is shut down, zebra starts. EVPN is off, and the
    flood entries that zebra has written go when the start is over. One that an operator
    wrote on a device of his own stays, and the show names it."""
    leaf1, _, _ = leaves
    names = ("leaf2", "leaf3")
    vxlan = "/frr-services:services/domain[name='dc']/transport/vxlan"
    expect(named(leaf1, 100, names), "zebra has both leaves", 60)
    expect(flooded_to(leaf1, 100, device, names), "the entries to both leaves", 60)
    foreign = "00:00:00:00:00:00 dev vxlan999 dst 192.0.2.99"
    run(
        leaf1,
        "ip link add vxlan999 type vxlan id 999 dstport 4790 local %s nolearning"
        % LO["leaf1"],
        "bridge fdb append %s self permanent" % foreign,
    )
    try:
        off = {"name": "dc", "transport": {"vxlan": {"admin-state": "disable"}}}
        content = {"frr-services:services": {"domain": [off]}}
        with zebra_away(tgen):
            edits_ok(leaf1, [("merge", "/frr-services:services", content)])
        topotest.expect_within(
            flooded_to(leaf1, 100, device, ()), None, START + LOOK, "the entries go"
        )
        unknown = [("vxlan999", 999, "192.0.2.99")]
        expect(unknown_entries(leaf1, unknown), "the operator's entry shown", 60)
        assert "192.0.2.99" in leaf1.cmd("bridge fdb show dev vxlan999")
    finally:
        edit_ok(leaf1, "remove", vxlan + "/admin-state")
        run(leaf1, "ip link del vxlan999")
    expect(flooded_to(leaf1, 100, device, names), "the entries to both again", 60)
