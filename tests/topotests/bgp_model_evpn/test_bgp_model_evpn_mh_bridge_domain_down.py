#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A local Ethernet segment and a bridge domain that is out of service, seen at
the peer r2. The SVI br0.100 of r1's bd100 moves from the VRF RED to BLUE,
where zebra ends the VNI (vrf-mismatch), or to the default VRF, where bgpd
keeps bd100 unpublished (wrong VRF): bd100 is not live, and comes back with
the SVI in RED. What the peer sees is the same for both.

- The segment's port leaves VLAN 100 meanwhile: r2 has no EAD per EVI route
  of bd100 when bd100 is live again, and the EAD per ES route does not carry
  its route target; the port back in the VLAN brings both. With
  ead-evi-send unset, enabled and disabled.
- The port leaves VLAN 100 and joins it again meanwhile: both are there.
- zebra restarted meanwhile, and the port left while it was away: as when
  the port leaves.
- The EAD per ES route carries the route targets of the other bridge
  domains alone while bd100 is out, with ead-evi-send unset, enabled and
  disabled. With bd100 the only bridge domain of the segment there is no
  EAD per ES route, and the ES route stays.
- With an ead-es-route-target list the route keeps the list while bd100 is
  out, and there is no such route with bd100 the only bridge domain.
- Nothing but the SVI moves: both routes and h1's MAC route with the
  segment's ESI are back.

r1 has the VRFs RED and BLUE and the VLAN-aware bridge br0 with the VLANs
100, 200 and 300, mapped to the VNIs 100, 200 and 300 by the VXLAN devices
vx100, vx200 and vx300, and hostbond1 in all three VLANs: the segment ESI
(r1's frr.conf). h1 behind hostbond1 is in VLAN 100. r1 declares the tenant
RED with the bridge domains bd100, bd200 and bd300. r2 has no VNI, it only
receives.

Each test starts with all three in service (all_in_service()) and needs
nothing else of the one before.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.evpn import evpn_bgp_macip_esis, evpn_zebra_replay_barrier
from lib.evpn_segment import carry_vni
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import DC, MODULE, ROOT, join, merge_base, tenant, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MULTIHOMING = ROOT + "/domain[name='dc']/evpn/multihoming"
VTEP = "10.0.0.1"
VNIS = (100, 200, 300)
SVI_IP = "10.10.100.1"
# the segment of r1's hostbond1, as its frr.conf has it
ESI = "03:44:38:39:ff:ff:01:00:00:01"
EAD_ES_TAG = "[1]:[4294967295]:"
EAD_EVI_TAG = "[1]:[0]:"
# ead-evi-send unset, and its two values
EVI_SEND = pytest.mark.parametrize(
    "send", [None, "enable", "disable"], ids=["unset", "enable", "disable"]
)
# where the SVI of bd100 is while bd100 is out
OUT_IN = pytest.mark.parametrize("vrf", ["BLUE", "default"])

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": VTEP,
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}


def services():
    "The domain dc and the tenant RED with a bridge domain per VNI."
    vplss = [
        {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}
        for vni in VNIS
    ]
    return join({MODULE: {"domain": [DC]}}, tenant("RED", vpls=vplss))


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1-eth1 (hostbond1)."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "192.0.2.11/24", "via 192.0.2.1")
    switch = tgen.add_switch("s-h1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    h1 = tgen.gears["h1"]
    for vrf, table in (("RED", 10), ("BLUE", 20)):
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
        r1.cmd_raises("ip link set %s up" % vrf)
    r1.cmd_raises("ip link add br0 type bridge vlan_filtering 1 stp_state 0")
    r1.cmd_raises("ip link set br0 up")
    for vni in VNIS:
        r1.cmd_raises("bridge vlan add vid %d dev br0 self" % vni)
        r1.cmd_raises(
            "ip link add vx%d type vxlan dstport 4789 local %s nolearning external"
            " vnifilter" % (vni, VTEP)
        )
        r1.cmd_raises("ip link set vx%d master br0 addrgenmode none" % vni)
        r1.cmd_raises("bridge vlan del vid 1 dev vx%d" % vni)
        carry_vni(r1, "vx%d" % vni, vni, vni)
        r1.cmd_raises("ip link set vx%d up" % vni)
    r1.cmd_raises("ip link add link br0 name br0.100 type vlan id 100")
    r1.cmd_raises("ip link set br0.100 master RED")
    r1.cmd_raises("ip addr add %s/24 dev br0.100" % SVI_IP)
    r1.cmd_raises("ip link set br0.100 up")
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br0")
    r1.cmd_raises("bridge vlan del vid 1 dev hostbond1")
    port_vlans(r1, VNIS)
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    h1.cmd_raises("ip link add link h1-eth0 name h1-eth0.100 type vlan id 100")
    h1.cmd_raises("ip addr add 10.10.100.11/24 dev h1-eth0.100")
    h1.cmd_raises("ip link set h1-eth0.100 up")
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "mh_local_es/%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    expect(lambda: backend(r1), "bgpd is no backend")
    merge_base(r1, BASE)
    edits_ok(r1, with_base(services(), BASE))
    expect(lambda: check_session(tgen), "no session", count=90)
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def port_vlans(r1, vids):
    "hostbond1 is in the VLANs vids of 100, 200 and 300, and in no other."
    for vid in VNIS:
        verb = "add" if vid in vids else "del"
        r1.cmd_raises("bridge vlan %s vid %d dev hostbond1" % (verb, vid))


def svi_in(r1, vrf):
    where = "nomaster" if vrf == "default" else "master " + vrf
    r1.cmd_raises("ip link set br0.100 " + where)


def multihoming(r1, leaves):
    "The multihoming settings of the domain dc are leaves and no other."
    edit_ok(r1, "remove", MULTIHOMING)
    if leaves:
        domain = {"name": "dc", "evpn": {"multihoming": leaves}}
        edit_ok(r1, "merge", ROOT, {MODULE: {"domain": [domain]}})


#
# what the routers show
#


def backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend: %s" % out


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def bridge_domain(r1, vni):
    """bgpd's VNI vni at r1, None where bgpd gave no answer or no VNI. bgpd
    prints the number of one VNI as a string."""
    out = r1.vtysh_json("show bgp l2vpn evpn vni %d json" % vni)
    return out if out and out.get("vni") == str(vni) else None


def bd100_is(r1, reason, live):
    "A check: bgpd's bd100 has the reason reason and is live or not."

    def check():
        out = bridge_domain(r1, 100)
        if out is None:
            return "bgpd gave no answer for VNI 100"
        want = {"modelReason": reason, "inKernel": "True" if live else "False"}
        return topotest.json_cmp(out, want)

    return check


def bd_values(r1, field, vnis):
    "The values of field (a string or a list) of r1's VNIs vnis, sorted."
    values = []
    for vni in vnis:
        value = (bridge_domain(r1, vni) or {}).get(field)
        assert value, "VNI %d at r1 has no %s" % (vni, field)
        values += value if isinstance(value, list) else [value]
    return sorted(values)


def values_of(node, key):
    "The values of key anywhere in node."
    got = []
    if isinstance(node, dict):
        for name, value in node.items():
            got += [value] if name == key else values_of(value, key)
    elif isinstance(node, list):
        for value in node:
            got += values_of(value, key)
    return got


def ead_routes(router, tag):
    """{rd: route} of the segment's EAD routes with tag in router's EVPN
    table (r1 has its own only, r2 those of r1 only), None for no answer."""
    out = router.vtysh_json("show bgp l2vpn evpn route type ead json")
    if out is None:
        return None
    return {
        rd: route
        for rd, entry in out.items()
        if isinstance(entry, dict)
        for prefix, route in entry.items()
        if prefix.startswith(tag) and ESI in prefix
    }


def ead_evi_of(tgen, vnis):
    """A check: the segment's EAD per EVI routes are those of r1's VNIs vnis
    alone, at r2 and at r1 (which makes them, so that a route on its way to
    r2 is not missed)."""
    want = bd_values(tgen.gears["r1"], "rd", vnis)

    def check():
        for name in ("r2", "r1"):
            found = ead_routes(tgen.gears[name], EAD_EVI_TAG)
            if found is None:
                return "%s gave no answer" % name
            if sorted(found) != want:
                return "EAD per EVI at %s: %s, wanted %s" % (name, sorted(found), want)
        return None

    return check


def ead_es_with(tgen, rts):
    """A check: r2 has one EAD per ES route of the segment, with the route
    targets rts alone, or none for rts None."""

    def check():
        found = ead_routes(tgen.gears["r2"], EAD_ES_TAG)
        if found is None:
            return "r2 gave no answer"
        got = [
            sorted(
                {
                    word[len("RT:") :]
                    for ecom in values_of(route, "extendedCommunity")
                    for word in ecom.get("string", "").split()
                    if word.startswith("RT:")
                }
            )
            for route in found.values()
        ]
        want = [] if rts is None else [sorted(rts)]
        return None if got == want else "EAD per ES at r2: %s, wanted %s" % (got, want)

    return check


def es_route_sent(tgen):
    """A check: r1 has the segment's ES route, and r2 its."""
    for name in ("r1", "r2"):
        out = tgen.gears[name].vtysh_json("show bgp l2vpn evpn route type es json")
        if out is None:
            return "%s gave no answer" % name
        if not any(
            ESI in prefix
            for entry in out.values()
            if isinstance(entry, dict)
            for prefix in entry
        ):
            return "no ES route at %s" % name
    return None


def local_es_evi(router, show, vni, present):
    """A check: the ES-EVIs of vni that the command show lists have the
    segment as local, or not. The answer is a JSON list."""

    def check():
        text = router.vtysh_cmd("%s vni %d json" % (show, vni))
        try:
            out = json.loads(text)
        except ValueError:
            out = None
        if not isinstance(out, list):
            return "no list of ES-EVIs: %r" % text
        found = [e for e in out if e.get("esi") == ESI and "local" in e.get("type", [])]
        return None if bool(found) == present else "%s: %s" % (show, out)

    return check


def zebra_has_es_evi(r1, vni, present):
    "A check: r1's zebra has the segment as local in vni, or not."
    return local_es_evi(r1, "show evpn es-evi", vni, present)


def bgpd_has_es_evi(r1, vni, present):
    "A check: r1's bgpd has the segment as local in vni, or not."
    return local_es_evi(r1, "show bgp l2vpn evpn es-evi", vni, present)


#
# the steps
#


def rts_of(r1, vnis):
    return bd_values(r1, "exportRts", vnis)


def all_in_service(tgen, leaves=None, vnis=VNIS):
    """br0.100 in RED, hostbond1 in the VLANs of vnis, the multihoming
    settings leaves: r2 has the EAD per EVI routes of vnis, unless
    ead-evi-send is disable, and the EAD per ES route."""
    r1 = tgen.gears["r1"]
    leaves = leaves or {}
    svi_in(r1, "RED")
    port_vlans(r1, vnis)
    multihoming(r1, leaves)
    expect(bd100_is(r1, "none", True), "bd100 live at the start")
    for vni in VNIS:
        expect(bgpd_has_es_evi(r1, vni, vni in vnis), "ES-EVI of %d at the start" % vni)
    sent = () if leaves.get("ead-evi-send") == "disable" else vnis
    expect(ead_evi_of(tgen, sent), "EAD per EVI at the start")
    rts = OWN_RT if "ead-es-route-target" in leaves else rts_of(r1, vnis)
    expect(ead_es_with(tgen, rts), "EAD per ES at the start")


def bd100_is_out(r1, vrf):
    """A check: bd100 is not live because its SVI is in vrf: zebra has ended the
    VNI in another tenant's, bgpd says it of the default one."""

    def check():
        out = r1.vtysh_json("show evpn vni 100 json")
        want = {"state": "Up"}
        if vrf != "default":
            want = {"state": "Down", "downReason": "vrf-mismatch"}
        reason = "wrong VRF" if vrf == "default" else "none"
        return topotest.json_cmp(out, want) or bd100_is(r1, reason, False)()

    return check


def bd100_out(r1, vrf):
    svi_in(r1, vrf)
    expect(bd100_is_out(r1, vrf), "bd100 not live with its SVI in %s" % vrf)


def bd100_back(r1):
    """bd100 is live again, and zebra has answered what bgpd asked at that.
    The request that waits for it is one for RED: it tells nothing of VNI
    100."""
    svi_in(r1, "RED")
    expect(bd100_is(r1, "none", True), "bd100 live with its SVI in RED again")
    result = evpn_zebra_replay_barrier(r1, vrf="RED")
    assert result is None, result


def without_vlan_100(tgen, send):
    "bd100 is live, hostbond1 not in its VLAN: neither route has bd100."
    r1 = tgen.gears["r1"]
    others = () if send == "disable" else (200, 300)
    expect(
        ead_evi_of(tgen, others),
        "no EAD per EVI of bd100, whose VLAN the port left",
        count=20,
    )
    expect(
        ead_es_with(tgen, rts_of(r1, (200, 300))),
        "EAD per ES without bd100, whose VLAN the port left",
        count=20,
    )


OWN_RT = ["65000:4444"]
OWN_RT_LEAVES = {
    "ead-es-route-target": {"as2": [{"global-admin": 65000, "local-admin": 4444}]}
}


def send_leaves(send):
    return {"ead-evi-send": send} if send else {}


#
# the tests
#


@OUT_IN
def test_svi_away_and_back(tgen, vrf):
    """br0.100 in vrf and back in RED, nothing else: r2 has both routes of
    the segment again, and h1's MAC route with the segment's ESI."""
    r1 = tgen.gears["r1"]
    h1 = tgen.gears["h1"]
    mac = h1.cmd_raises("cat /sys/class/net/h1-eth0/address").strip()
    all_in_service(tgen)

    def ping():
        status, out, _ = h1.net.cmd_status("ping -c 1 -W 1 %s" % SVI_IP, warn=False)
        return None if status == 0 else out

    def h1_at_r2():
        esis = evpn_bgp_macip_esis(tgen.gears["r2"], mac) or []
        return None if ESI in esis else "h1's ESIs at r2: %s" % esis

    expect(ping, "h1 reaches %s" % SVI_IP)
    expect(h1_at_r2, "h1 at r2 before")
    bd100_out(r1, vrf)
    expect(lambda: None if h1_at_r2() else "still there", "h1 gone from r2")
    bd100_back(r1)
    expect(ead_evi_of(tgen, VNIS), "EAD per EVI of all three")
    expect(ead_es_with(tgen, rts_of(r1, VNIS)), "EAD per ES with all three")
    expect(h1_at_r2, "h1 at r2 again")


@OUT_IN
@EVI_SEND
def test_port_leaves_while_out(tgen, send, vrf):
    """hostbond1 leaves VLAN 100 while bd100 is out, then bd100 is live
    again: neither route of the segment has it. The port back in the VLAN
    brings it."""
    r1 = tgen.gears["r1"]
    all_in_service(tgen, send_leaves(send))
    bd100_out(r1, vrf)
    port_vlans(r1, (200, 300))
    expect(zebra_has_es_evi(r1, 100, False), "zebra: the port left VLAN 100")
    bd100_back(r1)
    without_vlan_100(tgen, send)
    port_vlans(r1, VNIS)
    expect(ead_evi_of(tgen, () if send == "disable" else VNIS), "EAD per EVI again")
    expect(ead_es_with(tgen, rts_of(r1, VNIS)), "EAD per ES with bd100 again")


@OUT_IN
def test_port_leaves_and_joins_while_out(tgen, vrf):
    """hostbond1 leaves VLAN 100 and joins it again while bd100 is out: both
    routes have bd100 when it is live again."""
    r1 = tgen.gears["r1"]
    all_in_service(tgen)
    bd100_out(r1, vrf)
    port_vlans(r1, (200, 300))
    expect(zebra_has_es_evi(r1, 100, False), "zebra: the port left VLAN 100")
    port_vlans(r1, VNIS)
    expect(zebra_has_es_evi(r1, 100, True), "zebra: the port is in VLAN 100")
    bd100_back(r1)
    expect(ead_evi_of(tgen, VNIS), "EAD per EVI of all three")
    expect(ead_es_with(tgen, rts_of(r1, VNIS)), "EAD per ES with all three")


@OUT_IN
def test_port_leaves_while_zebra_is_away(tgen, vrf):
    """zebra stopped while bd100 is out, hostbond1 leaves VLAN 100, zebra
    started: bd100 is out as before. Live again, neither route has it."""
    r1 = tgen.gears["r1"]
    all_in_service(tgen)
    bd100_out(r1, vrf)
    r1.net.killRouterDaemons(["zebra"])
    port_vlans(r1, (200, 300))
    error = r1.net.startRouterDaemons(["zebra"])
    assert error == "", "starting zebra: %s" % error
    expect(bd100_is_out(r1, vrf), "bd100 not live with the new zebra")
    expect(zebra_has_es_evi(r1, 200, True), "the new zebra has the segment")
    expect(zebra_has_es_evi(r1, 100, False), "and not in VLAN 100")
    bd100_back(r1)
    without_vlan_100(tgen, None)


@OUT_IN
@EVI_SEND
def test_ead_es_route_while_out(tgen, send, vrf):
    """bd100 is out: the EAD per ES route has the route targets of bd200 and
    bd300 alone, and with bd100 back that of bd100 again."""
    r1 = tgen.gears["r1"]
    all_in_service(tgen, send_leaves(send))
    everything = rts_of(r1, VNIS)
    bd100_out(r1, vrf)
    expect(
        ead_es_with(tgen, rts_of(r1, (200, 300))),
        "EAD per ES without bd100, which is out",
        count=20,
    )
    bd100_back(r1)
    expect(ead_es_with(tgen, everything), "EAD per ES with bd100 again")


@OUT_IN
@pytest.mark.parametrize(
    "leaves", [{}, OWN_RT_LEAVES], ids=["targets-of-the-members", "own-targets"]
)
def test_ead_es_route_of_the_only_bridge_domain(tgen, leaves, vrf):
    """hostbond1 in VLAN 100 alone and bd100 out: r2 has no EAD per ES route
    of the segment, whether the domain has a list of its own for it or not.
    Its ES route stays there. EAD per ES is back with bd100."""
    r1 = tgen.gears["r1"]
    all_in_service(tgen, leaves, vnis=(100,))
    expect(lambda: es_route_sent(tgen), "the ES route at the start")
    bd100_out(r1, vrf)
    expect(
        lambda: es_route_sent(tgen),
        "the ES route with the only bridge domain out",
        count=5,
    )
    expect(
        ead_es_with(tgen, None),
        "no EAD per ES route with its only bridge domain out",
        count=20,
    )
    result = es_route_sent(tgen)
    assert result is None, "no EAD per ES route: %s" % result
    bd100_back(r1)
    rts = OWN_RT if leaves else rts_of(r1, (100,))
    expect(ead_es_with(tgen, rts), "EAD per ES again")


@OUT_IN
def test_own_ead_es_targets_while_out(tgen, vrf):
    """The domain has a list of route targets for its EAD per ES routes: the
    route keeps it while bd100 is out and when it is back."""
    r1 = tgen.gears["r1"]
    all_in_service(tgen, OWN_RT_LEAVES)
    bd100_out(r1, vrf)
    expect(ead_evi_of(tgen, (200, 300)), "EAD per EVI of bd100 gone")
    expect(ead_es_with(tgen, OWN_RT), "EAD per ES with the domain's list")
    bd100_back(r1)
    expect(ead_evi_of(tgen, VNIS), "EAD per EVI of bd100 again")
    expect(ead_es_with(tgen, OWN_RT), "EAD per ES with the domain's list, bd100 back")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
