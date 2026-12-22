#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Ethernet segments of a model bgpd over an underlay VRF that the kernel
renames and names back, with no edit on either PE: zebra deletes its VNIs
at bgpd and forgets the peers of the segments, bgpd keeps its bridge domain
and is told of nothing else. The VRF back under its name:

- the peer is a VTEP of the segments again, there is one designated
  forwarder on the shared segment, and the MAC of h2 has its next hop group
  in the kernel;
- a peer that left the shared segment meanwhile takes no part in its
  election: pe1 is the designated forwarder.

And a VXLAN device that goes down and up, which ends the VNI alone, takes
the peer from the segments and brings it again.

pe1 and pe2 have the VRF UNDER with the EVPN session in it and the bridge
br100 with vxlan100 (VNI 100). hostbond1 of both is the segment SHARED
with the higher preference at pe2, hostbond2 of pe2 alone the segment
REMOTE with h2 behind it.

The tests run in order. Each leaves both PEs on the shared segment and the
underlay under its name.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.evpn import evpn_vxlan_dynamic_nh_fdb_reject
from lib.mgmt_edit import config
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

UNDER = "UNDER"
VTEP = {"pe1": "10.0.0.1", "pe2": "10.0.0.2"}
# type 3 of the es-sys-mac and the es-id of the frr.conf files
SHARED = "03:44:38:39:ff:ff:01:00:00:01"
REMOTE = "03:44:38:39:ff:ff:02:00:00:02"


def build_topo(tgen):
    "pe1 and pe2 on s1, h2 behind pe2-eth1."
    switch = tgen.add_switch("s1")
    for name in ("pe1", "pe2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h2", "10.10.100.12/24", "via 10.10.100.1")
    switch = tgen.add_switch("s-h2")
    switch.add_link(tgen.gears["pe2"])
    switch.add_link(tgen.gears["h2"])


def add_bond(router, bond, port):
    router.cmd_raises("ip link add %s type bond mode active-backup" % bond)
    router.cmd_raises("ip link set %s down" % port)
    router.cmd_raises("ip link set %s master %s" % (port, bond))
    router.cmd_raises("ip link set %s master br100" % bond)
    router.cmd_raises("ip link set %s up" % bond)
    router.cmd_raises("ip link set %s up" % port)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in ("pe1", "pe2"):
        pe = tgen.gears[name]
        pe.cmd_raises("ip link add %s type vrf table 1001" % UNDER)
        pe.cmd_raises("ip link set %s up" % UNDER)
        pe.cmd_raises("ip link set %s-eth0 master %s" % (name, UNDER))
        # h2's MAC stays in the bridge for the whole module: 3600 s
        pe.cmd_raises("ip link add br100 type bridge ageing_time 360000")
        pe.cmd_raises("ip link set br100 up")
        pe.cmd_raises(
            "ip link add vxlan100 type vxlan id 100 dstport 4789 local %s nolearning"
            % VTEP[name]
        )
        pe.cmd_raises("ip link set vxlan100 master br100 addrgenmode none")
        pe.cmd_raises("ip link set vxlan100 up")
        # no host is behind the shared segment, its port only has a carrier
        pe.cmd_raises("ip link add port1 type dummy")
        add_bond(pe, "hostbond1", "port1")
    add_bond(tgen.gears["pe2"], "hostbond2", "pe2-eth1")
    for name in ("pe1", "pe2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "mh_underlay/%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def h2_mac(tgen):
    return tgen.gears["h2"].cmd_raises("cat /sys/class/net/h2-eth0/address").strip()


def bgp_peer_active(pe1, esi):
    "Whether pe1's bgpd lists pe2 as an active VTEP of the segment esi."
    out = pe1.vtysh_cmd("show bgp l2vpn evpn es %s json" % esi, isjson=True)
    for vtep in out.get("vteps", []) if isinstance(out, dict) else []:
        if vtep.get("vtep_ip") == VTEP["pe2"]:
            return "active" in vtep.get("flags", [])
    return False


def zebra_es(pe1, esi):
    "zebra's segment (show evpn es <esi> json), {} if none."
    out = pe1.vtysh_cmd("show evpn es %s json" % esi, isjson=True)
    return out if isinstance(out, dict) else {}


def segments(tgen, on_shared):
    """A check: pe2 is a VTEP of REMOTE at pe1, in bgpd and in zebra, and h2's
    MAC is in pe1's kernel behind REMOTE's next hop group. pe2 is on SHARED
    (on_shared) and pe1 not its designated forwarder, or it is not and pe1
    is."""
    pe1 = tgen.gears["pe1"]
    mac = h2_mac(tgen)

    def check():
        for esi, there in ((REMOTE, True), (SHARED, on_shared)):
            if bgp_peer_active(pe1, esi) != there:
                return "pe2 a VTEP of %s at bgpd: %s" % (esi, not there)
            es = zebra_es(pe1, esi)
            vteps = [v.get("vtep") for v in es.get("vteps", [])]
            if vteps != ([VTEP["pe2"]] if there else []):
                return "zebra's segment %s: %s" % (esi, es)
        # es is SHARED's
        if ("nonDF" in es.get("flags", [])) != on_shared:
            return "pe1 the designated forwarder: %s" % es
        fdb = json.loads(pe1.cmd_raises("bridge -j fdb show dev vxlan100") or "[]")
        nhg = zebra_es(pe1, REMOTE).get("nexthopGroup")
        mine = [e for e in fdb if e.get("mac", "").lower() == mac.lower()]
        if not any(e.get("nhid") == nhg for e in mine):
            return "h2's MAC not through the group %s: %s" % (nhg, mine)
        return None

    return check


def vni_live(pe1, live):
    "A check: VNI 100 is zebra's at pe1's bgpd, or not."

    def check():
        out = pe1.vtysh_cmd("show bgp l2vpn evpn vni 100 json", isjson=True)
        return None if (out.get("inKernel") == "True") == live else "VNI 100: %s" % out

    return check


def underlay_away(pe1):
    """The kernel renames the underlay VRF, which stays up: its session and
    routes stay. Another VRF has zebra look at its EVPN VRF again."""
    pe1.cmd_raises("ip link set %s name AWAY" % UNDER)
    pe1.cmd_raises("ip link add OTHER type vrf table 1002")
    pe1.cmd_raises("ip link set OTHER up")
    expect(vni_live(pe1, False), "the underlay renamed")


def underlay_back(pe1):
    pe1.cmd_raises("ip link set AWAY name %s" % UNDER)
    pe1.cmd_raises("ip link del OTHER")
    expect(vni_live(pe1, True), "the underlay back")


def pe2_on_shared(tgen, on):
    "pe2 joins the shared segment, or leaves it."
    if on:
        lines = "evpn mh es-id 1\nevpn mh es-sys-mac 44:38:39:ff:ff:01\n"
    else:
        lines = "no evpn mh es-id\nno evpn mh es-sys-mac\n"
    config(tgen.gears["pe2"], "configure terminal\ninterface hostbond1\n" + lines)


def has_ead_of_pe2(tgen):
    "Whether pe1's EVPN table has an EAD route of SHARED from pe2."
    out = tgen.gears["pe1"].vtysh_cmd(
        "show bgp vrf %s l2vpn evpn route type 1 json" % UNDER, isjson=True
    )
    for rd, routes in out.items():
        if not isinstance(routes, dict):
            continue
        for prefix, entry in routes.items():
            if SHARED not in prefix or not isinstance(entry, dict):
                continue
            if VTEP["pe2"] in json.dumps(entry.get("paths", [])):
                return True
    return False


def test_segments(tgen):
    "pe2 is a VTEP of both segments at pe1, and pe1 forwards to h2 through it."
    reject = evpn_vxlan_dynamic_nh_fdb_reject(tgen.gears["pe1"])
    if reject:
        pytest.skip(reject)

    def known():
        tgen.gears["h2"].run("ping -c 1 -W 1 10.10.100.1")
        return segments(tgen, True)()

    expect(known, "at the start", count=120)


def test_vxlan_device_down_and_up(tgen):
    "The VNI ends and comes back: so does pe2 on the segments."
    pe1 = tgen.gears["pe1"]
    pe1.cmd_raises("ip link set vxlan100 down")
    expect(vni_live(pe1, False), "the device down")

    def gone():
        for esi in (REMOTE, SHARED):
            if bgp_peer_active(pe1, esi) or zebra_es(pe1, esi).get("vteps"):
                return "pe2 still a VTEP of %s: %s" % (esi, zebra_es(pe1, esi))
        return None

    _, left = topotest.run_and_expect(gone, None, count=20, wait=1)
    pe1.cmd_raises("ip link set vxlan100 up")
    expect(segments(tgen, True), "the device up")
    assert left is None, "the device down: %s" % left


def test_underlay_renamed_and_back(tgen):
    "The peer is there before and after: it is told to zebra again."
    pe1 = tgen.gears["pe1"]
    expect(segments(tgen, True), "before")
    underlay_away(pe1)
    underlay_back(pe1)
    expect(segments(tgen, True), "the underlay back")


def test_peer_leaves_without_the_underlay(tgen):
    "The peer leaves the shared segment while pe1's EVPN has no underlay."
    pe1 = tgen.gears["pe1"]
    expect(segments(tgen, True), "before")
    underlay_away(pe1)
    pe2_on_shared(tgen, False)
    expect(lambda: "a route" if has_ead_of_pe2(tgen) else None, "pe2 left the segment")
    underlay_back(pe1)
    _, left = topotest.run_and_expect(segments(tgen, False), None, count=60, wait=1)
    pe2_on_shared(tgen, True)
    expect(segments(tgen, True), "pe2 on the segment again")
    assert left is None, "the underlay back without pe2: %s" % left


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
