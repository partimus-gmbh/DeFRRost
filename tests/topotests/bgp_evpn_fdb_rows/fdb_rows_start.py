# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Rows with zebra's marks on the VXLAN device that no table of zebra names, over
a start of zebra: what an earlier zebra left, and what another program wrote.
The start is over 120 s behind it, or at the time that -K names. test_* are the
cases for both forms of the VXLAN device.
"""

from fdb_rows_cases import behind, segments_are_known
from fdb_rows_common import (
    LO,
    expect,
    forget,
    is_gone,
    map_vni,
    remote_rows,
    rows_are,
    run,
    source,
    speak,
    stays,
    vxlan_device,
    write_static,
)
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, edits_ok, typed_merge, vrf_xpath
from lib.vrf_contradiction import pids

# the start without -K, and some time for the look behind it
START = 120
LOOK = 30

NO_ROW = {"bridge": [], "device": []}

# the tenant of the last case: its L3VNI, the VLAN of that, and what leaf2 has
L3VNI = 500
L3VLAN = 50
PREFIX = "10.2.0.0/24"


def foreign(leaf, mac, device):
    "Another program writes both rows of mac to leaf3, with zebra's mark."
    run(
        leaf,
        "bridge fdb replace %s dev %s dst %s self%s dynamic extern_learn"
        % (mac, device, LO["leaf3"], source(leaf, device, 100)),
        "bridge fdb replace %s dev %s vlan 10 master dynamic extern_learn"
        % (mac, device),
    )
    now = rows_are(leaf, mac, 100, device, remote_rows(device, LO["leaf3"]))()
    assert now is None, "the rows of %s are not written: %s" % (mac, now)


def look(leaf):
    "What zebra shows of its search for rows that nobody names."
    out = leaf.vtysh_cmd("show evpn json", isjson=True)
    return out["leftoverRows"]


def test_wanted_rows_over_a_start(tgen, leaves, device):
    """zebra is killed and starts, bgpd stays. The rows of leaf2's hosts, a
    learned one and a static one, are there all the time."""
    leaf1, leaf2, _ = leaves
    learned, static = "00:00:5e:00:53:41", "00:00:5e:00:53:42"
    speak(leaf2, learned)
    write_static(leaf2, static)
    behind(leaf1, learned, 100, device, leaf2)
    behind(leaf1, static, 100, device, leaf2, static=True)
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    for mac, is_static in ((learned, False), (static, True)):
        wanted = remote_rows(device, LO["leaf2"], is_static)
        stays(rows_are(leaf1, mac, 100, device, wanted), "the rows of %s" % mac, 10)
        behind(leaf1, mac, 100, device, leaf2, static=is_static)
    segments_are_known(leaf1)


def test_a_row_of_another_program(leaves, device):
    """Another program writes rows for a MAC nobody has while zebra runs. They
    go, at the latest when zebra's start is over."""
    leaf1, _, _ = leaves
    mac = "00:00:5e:00:53:43"
    foreign(leaf1, mac, device)
    topotest.expect_within(
        rows_are(leaf1, mac, 100, device, NO_ROW), None, START + LOOK, "the rows go"
    )


def test_rows_of_hosts_that_left_meanwhile(tgen, leaves, device):
    """zebra is killed, two hosts leave leaf2, zebra starts without -K. Nobody
    names their rows any more: they go when the start is over."""
    leaf1, leaf2, _ = leaves
    learned, static = "00:00:5e:00:53:44", "00:00:5e:00:53:45"
    speak(leaf2, learned)
    write_static(leaf2, static)
    behind(leaf1, learned, 100, device, leaf2)
    behind(leaf1, static, 100, device, leaf2, static=True)
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    try:
        forget(leaf2, learned)
        forget(leaf2, static)
        for mac in (learned, static):
            expect(is_gone(leaf2, mac, 100), "leaf2 without %s" % mac)
    finally:
        start_router_daemons(tgen, "leaf1", ["zebra"])
    segments_are_known(leaf1)
    now = look(leaf1)
    assert 0 < now.pop("startEndsInSeconds") <= START, now
    unknown = {"count": 0, "rows": []}
    waits = {"startOver": False, "look": "waits", "wholeReads": 0, "found": 0}
    waits["floodUnknown"] = unknown
    assert now == waits, "the look in the start: %s" % now

    def left():
        "What is left of either host."
        found = [rows_are(leaf1, m, 100, device, NO_ROW)() for m in (learned, static)]
        return [text for text in found if text]

    topotest.expect_within(left, [], START + LOOK, "the rows of both go")

    def ended():
        "The look found both and has ended: a read without a find is the last."
        now = look(leaf1)
        reads = now.pop("wholeReads")
        over = {"startOver": True, "look": "over", "found": 2}
        over["floodUnknown"] = unknown
        return None if now == over and 2 <= reads <= 4 else "%s, %s" % (now, reads)

    topotest.expect_within(ended, None, LOOK, "the look ends")


def test_the_bridges_half_of_a_leftover(tgen, leaves, device):
    """zebra is killed, a static host leaves leaf2, and the device loses its row.
    What the bridge has is static and sticky: no frame of the host moves it. It
    goes when zebra's start is over."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:48"
    write_static(leaf2, mac)
    behind(leaf1, mac, 100, device, leaf2, static=True)
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    try:
        forget(leaf2, mac)
        expect(is_gone(leaf2, mac, 100), "leaf2 without %s" % mac)
        run(
            leaf1,
            "bridge fdb del %s dev %s self%s"
            % (mac, device, source(leaf1, device, 100)),
        )
        half = dict(remote_rows(device, LO["leaf2"], static=True), device=[])
        now = rows_are(leaf1, mac, 100, device, half)()
        assert now is None, "the bridge has not its row alone: %s" % now
    finally:
        start_router_daemons(tgen, "leaf1", ["zebra"])
    segments_are_known(leaf1)
    topotest.expect_within(
        rows_are(leaf1, mac, 100, device, NO_ROW), None, START + LOOK, "the row goes"
    )


def test_a_row_of_another_program_in_a_graceful_start(tgen, leaves, device):
    """zebra starts with -K, and bgpd is not there. Another program writes rows
    for a MAC nobody has. zebra does not take it for a remote host, and the rows
    go when the start is over."""
    leaf1, _, _ = leaves
    mac = "00:00:5e:00:53:46"
    options = leaf1.net.daemons_options.get("zebra", "")
    kill_router_daemons(tgen, "leaf1", ["zebra", "bgpd"], save_config=False)
    leaf1.net.daemons_options["zebra"] = (options + " -K30").strip()
    try:
        start_router_daemons(tgen, "leaf1", ["zebra"])
        foreign(leaf1, mac, device)
        stays(is_gone(leaf1, mac, 100), "zebra without %s" % mac, 10)
        topotest.expect_within(
            rows_are(leaf1, mac, 100, device, NO_ROW), None, 30 + LOOK, "the rows go"
        )
    finally:
        leaf1.net.daemons_options["zebra"] = options
        start_router_daemons(tgen, "leaf1", ["bgpd"])
    segments_are_known(leaf1)


def tenant_device(leaf):
    "The VRF of the tenant, and its VLAN of br0 in it."
    run(
        leaf,
        "ip link add tenant type vrf table 1001",
        "ip link set tenant up",
        "ip link set br0.%d master tenant" % L3VLAN,
    )


def tenant(leaf, router_mac, single):
    "leaf has the tenant with its L3VNI on a VXLAN device."
    run(
        leaf,
        "bridge vlan add vid %d dev br0 self" % L3VLAN,
        "ip link add link br0 name br0.%d type vlan id %d" % (L3VLAN, L3VLAN),
        "ip link set br0.%d address %s addrgenmode none" % (L3VLAN, router_mac),
    )
    tenant_device(leaf)
    run(leaf, "ip link set br0.%d up" % L3VLAN)
    if single:
        map_vni(leaf, L3VNI, L3VLAN)
    else:
        vxlan_device(leaf, L3VNI, vlan=L3VLAN)
    network = {"network": [{"prefix": PREFIX}]} if leaf.name == "leaf2" else {}
    evpn = {"l3vni": L3VNI, "ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    content = {
        "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": evpn}]},
        "frr-bgp:bgp": {
            "autonomous-system": 65000,
            "router-id": LO[leaf.name],
            "network-requires-rib-route": False,
            "address-family": {"ipv4-unicast": network},
        },
    }
    edits_ok(leaf, [typed_merge(leaf, "tenant", content)])


def l3vni_is(leaf, up):
    "A check: the L3VNI is up in its tenant, or it is not."

    def check():
        got = leaf.vtysh_cmd("show evpn vni %d json" % L3VNI, isjson=True) or {}
        is_up = got.get("state") == "Up" and got.get("tenantVrf") == "tenant"
        return None if is_up == up else "the L3VNI is %s" % got

    return check


def test_a_router_mac_whose_tenant_comes_late(tgen, leaves, device):
    """zebra is killed, leaf2 has no route for the tenant any more, and the
    tenant's VRF goes at leaf1. zebra starts, and its start is over without the
    VRF. Then it comes. The rows of leaf2's router MAC, which nobody names, go.
    The VRF has another number then, and no daemon of leaf1 has the old one any more:
    all go on."""
    leaf1, leaf2, _ = leaves
    mac = "00:00:5e:00:53:62"
    single = device == "vxlan0"
    of_tenant = "vxlan0" if single else "vxlan%d" % L3VNI
    tenant(leaf1, "00:00:5e:00:53:61", single)
    tenant(leaf2, mac, False)
    there = rows_are(
        leaf1, mac, L3VNI, of_tenant, remote_rows(of_tenant, LO["leaf2"]), L3VLAN
    )
    expect(l3vni_is(leaf1, True), "the L3VNI of leaf1")
    expect(there, "the rows of leaf2's router MAC", 60)

    def no_route():
        "bgpd of leaf1 has no route of leaf2's tenant."
        got = leaf1.vtysh_cmd("show bgp l2vpn evpn route type 5 json", isjson=True)
        return None if PREFIX.split("/", maxsplit=1)[0] not in str(got) else str(got)

    assert no_route(), "leaf1 has the route of leaf2's tenant"
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    try:
        path = "/frr-bgp:bgp/address-family/ipv4-unicast/network[prefix='%s']"
        edit_ok(leaf2, "delete", vrf_xpath("tenant", path % PREFIX))
        expect(no_route, "leaf1 without a route of leaf2's tenant")
        run(leaf1, "ip link del tenant")
    finally:
        start_router_daemons(tgen, "leaf1", ["zebra"])
    # an L3VNI without its tenant is not EVPN's yet
    stays(l3vni_is(leaf1, False), "the L3VNI without its tenant", START + LOOK)
    now = there()
    assert now is None, "the rows before the tenant comes: %s" % now
    before = pids(leaf1)
    tenant_device(leaf1)
    expect(l3vni_is(leaf1, True), "the L3VNI of leaf1 with its tenant")
    none = rows_are(leaf1, mac, L3VNI, of_tenant, NO_ROW, L3VLAN)
    topotest.expect_within(none, None, LOOK, "the rows of the router MAC go")
    assert pids(leaf1) == before, "a daemon of leaf1 ended"
