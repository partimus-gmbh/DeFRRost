#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the end of an instance and the teardown of an Ethernet
segment leave of EVPN multihoming (classic bgpd).

Topology: tor1 (VTEP 1.1.1.1) and tor2 (VTEP 2.2.2.2), iBGP to the route
reflector spine (next-hop-self for the underlay, so that each VTEP
resolves at the other TOR); hostd1 and hostd2 each attached to both TORs by a bond,
two segments (ES 1 and ES 2, the same system MAC on both TORs), VNI 1000.
tor1 runs disable-ead-evi-rx and no use-es-l3nhg in its EVPN instance (the
default one) and has a tenant RED and a view V1; tor2 runs
disable-ead-evi-tx, so tor1 learns tor2's attachment to the segments by
the EAD-ES routes alone and uses tor2 only while EAD-EVI receive is off.

- removing the view and the tenant leaves the multihoming settings of
  the EVPN instance: in tor1's running configuration, and in use (tor2 an
  active VTEP of both segments at tor1). Removing the EVPN instance resets
  them: a new one starts without them.
- tor1's segments torn down while tor2's ES routes were installed:
  tor1 keeps no ES route reference on tor2 (no "esr" on the VTEP), and
  once tor2's segments go too, tor1's bgpd holds no ES VTEP (memory
  statistics, "BGP EVPN ES VTEP").
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import shutdown_bringup_interface_in_kernel

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: the EVPN instance role moving between classic instances"
    ),
]

TORS = {"tor1": "1.1.1.1", "tor2": "2.2.2.2"}
ESIS = ["03:44:38:39:ff:ff:01:00:00:01", "03:44:38:39:ff:ff:01:00:00:02"]
SYS_MAC = "44:38:39:ff:ff:01"


def build_topo(tgen):
    for name in ("tor1", "tor2", "spine", "hostd1", "hostd2"):
        tgen.add_router(name)

    # tor1-eth0, spine-eth0
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["tor1"])
    switch.add_link(tgen.gears["spine"])
    # tor2-eth0, spine-eth1
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["tor2"])
    switch.add_link(tgen.gears["spine"])
    # torN-eth1 to hostd1-eth0/1, torN-eth2 to hostd2-eth0/1
    for index, host in ((1, "hostd1"), (2, "hostd2")):
        for tor in ("tor1", "tor2"):
            switch = tgen.add_switch("s%d%s" % (index, tor))
            switch.add_link(tgen.gears[tor])
            switch.add_link(tgen.gears[host])


def make_bond(node, bond, members, sys_mac):
    "An LACP bond of members, as the bgp_evpn_mh suite makes them."
    node.run("ip link add dev %s type bond mode 802.3ad" % bond)
    node.run("ip link set dev %s type bond lacp_rate 1" % bond)
    node.run("ip link set dev %s type bond miimon 100" % bond)
    node.run("ip link set dev %s type bond min_links 1" % bond)
    node.run("ip link set dev %s type bond ad_actor_system %s" % (bond, sys_mac))
    for member in members:
        shutdown_bringup_interface_in_kernel(node.tgen, node.name, member, False)
        node.run("ip link set dev %s master %s" % (member, bond))
        shutdown_bringup_interface_in_kernel(node.tgen, node.name, member, True)
    shutdown_bringup_interface_in_kernel(node.tgen, node.name, bond, True)


def make_tor(tor, vtep):
    "Bridge with VLAN 1000, VNI 1000 on vx-1000, the two segment bonds."
    tor.run("ip link add dev bridge type bridge stp_state 0")
    tor.run("ip link set dev bridge type bridge vlan_filtering 1")
    tor.run("ip link set dev bridge type bridge mcast_snooping 0")
    shutdown_bringup_interface_in_kernel(tor.tgen, tor.name, "bridge", True)
    tor.run("/sbin/bridge vlan add vid 1000 dev bridge self")

    tor.run(
        "ip link add dev vx-1000 type vxlan id 1000 dstport 4789 local %s nolearning"
        % vtep
    )
    shutdown_bringup_interface_in_kernel(tor.tgen, tor.name, "vx-1000", True)
    tor.run("ip link set dev vx-1000 master bridge")
    tor.run("/sbin/bridge link set dev vx-1000 neigh_suppress on")
    tor.run("/sbin/bridge link set dev vx-1000 learning off")
    tor.run("/sbin/bridge vlan del vid 1 dev vx-1000")
    tor.run("/sbin/bridge vlan add vid 1000 untagged pvid dev vx-1000")

    for index in (1, 2):
        bond = "hostbond%d" % index
        make_bond(tor, bond, ["%s-eth%d" % (tor.name, index)], SYS_MAC)
        tor.run("ip link set dev %s master bridge" % bond)
        tor.run("/sbin/bridge vlan del vid 1 dev %s" % bond)
        tor.run("/sbin/bridge vlan add vid 1000 untagged pvid dev %s" % bond)


def setup_module(module):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    for name, vtep in TORS.items():
        make_tor(tgen.gears[name], vtep)
    tor1 = tgen.gears["tor1"]
    tor1.run("ip link add RED type vrf table 1001")
    shutdown_bringup_interface_in_kernel(tgen, "tor1", "RED", True)

    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()

    for host in ("hostd1", "hostd2"):
        node = tgen.gears[host]
        make_bond(
            node, "torbond", ["%s-eth0" % host, "%s-eth1" % host], "00:00:00:00:00:00"
        )


def teardown_module(_mod):
    get_topogen().stop_topology()


def wait_for(check, what, count=60):
    "Run check (None when met, else why not) until it is met."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def es_vtep_flags(router, esi, vtep):
    """The flags of vtep on segment esi at router: a set, None when the
    segment or the VTEP is not there."""
    for es in router.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True) or []:
        if es.get("esi") != esi:
            continue
        for entry in es.get("vteps", []):
            if entry.get("vtep_ip") == vtep:
                return set(entry.get("flags", []))
    return None


def vtep_flags_are(router, vtep, flags):
    "A check: vtep has flags (a set; None: absent) on both segments."

    def check():
        got = {esi: es_vtep_flags(router, esi, vtep) for esi in ESIS}
        if any(value != flags for value in got.values()):
            return "%s at %s: %s, due %s" % (vtep, router.name, got, flags)
        return None

    return check


def es_vtep_allocations(router):
    """How many ES VTEPs router's bgpd holds (its memory statistics). vtysh
    answers {"bgpd": {"bgpd": [...], "libfrr": [...]}}: the daemon, then
    its memory groups. None: the type was never allocated."""
    memory = router.vtysh_cmd("show memory bgpd json", isjson=True) or {}
    groups = memory.get("bgpd", {})
    for memtype in groups.get("bgpd", []) if isinstance(groups, dict) else []:
        if memtype.get("name") == "BGP EVPN ES VTEP":
            return memtype.get("currentAllocations")
    return None


def running_lines(router):
    "bgpd's running configuration at router, as stripped lines."
    return [
        line.strip()
        for line in router.vtysh_cmd("show running-config bgpd").splitlines()
    ]


def test_sessions_and_segments():
    "tor2 is an ES route holder and an active VTEP of both segments at tor1."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    spine = tgen.gears["spine"]

    def sessions():
        peers = (
            spine.vtysh_cmd("show bgp summary json", isjson=True)
            .get("ipv4Unicast", {})
            .get("peers", {})
        )
        states = {ip: peer.get("state") for ip, peer in peers.items()}
        if states != {"10.0.1.1": "Established", "10.0.2.1": "Established"}:
            return "spine's sessions: %s" % states
        return None

    wait_for(sessions, "the sessions of the spine")
    tor1 = tgen.gears["tor1"]

    def vtep_route():
        # EVPN routes of tor2 (types 1 and 4 too) are valid at tor1 only
        # while its VTEP address resolves: the spine sets itself as the
        # next hop of the reflected underlay routes
        routes = tor1.vtysh_cmd("show ip route 2.2.2.2/32 json", isjson=True)
        if not any(path.get("installed") for path in routes.get("2.2.2.2/32", [])):
            return "no installed route to tor2's VTEP: %s" % routes
        return None

    wait_for(vtep_route, "tor2's VTEP reachable at tor1")
    wait_for(
        vtep_flags_are(tor1, "2.2.2.2", {"esr", "active"}),
        "tor2 on the segments at tor1",
        count=120,
    )
    count = es_vtep_allocations(tor1)
    assert count == 2, "tor1 holds %s ES VTEPs, due 2 (tor2 on each)" % count


def test_view_and_tenant_end_keep_the_mh_settings():
    "The end of a view and of a tenant leaves the EVPN instance's settings."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tor1 = tgen.gears["tor1"]
    tor1.vtysh_cmd(
        "configure terminal\nno router bgp 65001 view V1\nno router bgp 65000 vrf RED"
    )

    def gone():
        lines = running_lines(tor1)
        left = [
            line
            for line in ("router bgp 65001 view V1", "router bgp 65000 vrf RED")
            if line in lines
        ]
        return "still configured: %s" % left if left else None

    wait_for(gone, "the view and the tenant removed at tor1")
    lines = running_lines(tor1)
    for line in ("disable-ead-evi-rx", "no use-es-l3nhg"):
        assert line in lines, "tor1 lost '%s' with the view and the tenant" % line
    # EAD-EVI receive still off: tor2, which sends no EAD-EVI, stays active
    check = vtep_flags_are(tor1, "2.2.2.2", {"esr", "active"})
    assert check() is None, check()


def test_local_segment_teardown_drops_es_routes():
    "tor1's segments go: tor1 keeps no ES route reference on tor2."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tor1 = tgen.gears["tor1"]
    tor1.vtysh_cmd(
        "configure terminal\n"
        "interface hostbond1\nno evpn mh es-id 1\nexit\n"
        "interface hostbond2\nno evpn mh es-id 2\nexit"
    )
    # tor1 holds no ES route of tor2 any more (the ES table went with the
    # local segment); tor2 stays a VTEP of the remote segments by EAD-ES
    wait_for(
        vtep_flags_are(tor1, "2.2.2.2", {"active"}),
        "tor2 on tor1's remote segments, without an ES route",
    )


def test_all_segments_gone_leave_no_vtep():
    "tor2's segments go too: tor1 holds no ES VTEP (the residual)."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tor1, tor2 = tgen.gears["tor1"], tgen.gears["tor2"]
    tor2.vtysh_cmd(
        "configure terminal\n"
        "interface hostbond1\nno evpn mh es-id 1\nexit\n"
        "interface hostbond2\nno evpn mh es-id 2\nexit"
    )
    wait_for(
        vtep_flags_are(tor1, "2.2.2.2", None),
        "no segment with tor2 at tor1",
    )

    def no_vtep():
        count = es_vtep_allocations(tor1)
        return None if count == 0 else "tor1 holds %s ES VTEPs" % count

    wait_for(no_vtep, "the ES VTEPs freed at tor1", count=10)


def test_evpn_instance_end_resets_the_mh_settings():
    "A new EVPN instance starts without the old one's settings."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tor1 = tgen.gears["tor1"]
    tor1.vtysh_cmd("configure terminal\nno router bgp 65000")

    def gone():
        if "router bgp 65000" in running_lines(tor1):
            return "the EVPN instance still configured"
        return None

    wait_for(gone, "the EVPN instance removed at tor1")
    tor1.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "bgp router-id 1.1.1.1\n"
        "address-family l2vpn evpn\n"
        "advertise-all-vni"
    )

    def back():
        lines = running_lines(tor1)
        if "advertise-all-vni" not in lines:
            return "the new EVPN instance not configured yet"
        kept = [
            line for line in ("disable-ead-evi-rx", "no use-es-l3nhg") if line in lines
        ]
        return "the new EVPN instance has %s" % kept if kept else None

    wait_for(back, "the new EVPN instance at tor1")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
