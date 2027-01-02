#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A bridge domain of a model bgpd (r1: zebra, mgmtd, bgpd --model) that
loses its RD to another holder: what it originated is withdrawn under the
RD it had, its EAD per EVI route included, and it keeps what it imported
and goes on importing, seen at the peer r2 and in r1's zebra.

r1 has the tenant RED with bd100 (VNI 100, br100 in VRF RED) and
hostbond1 in vb100, the bridge under br100, an Ethernet segment: r1 sends
an EAD per EVI route of the segment for VNI 100 under bd100's RD
10.0.0.1:100. r2 is a VTEP of VNI 100 whose bridge holds static entries of
two hosts (dummy devices in br100): r2's RT-2 routes, which r1 imports into
its zebra as remote MACs.

bd100 is given the configured RD 10.0.0.1:300, the automatic RD of bd300
(VNI 300, no device): bgpd runs with zebra's router ID, so the commit
accepts it, bd100 is in RD conflict, and r1's zebra keeps r2's MAC through
the change: bgpd neither withdraws nor installs it again (zebra's log
between the commit and the import of a new MAC holds no delete of it).
Then bd100's rd auto-index is the number the segment's fragment has: bd100
originates under it, the segment has its routes under another RD. The
segment is removed: bd100 stays there. bd100's rd auto-index is removed:
bd100 originates under 10.0.0.1:100 again.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.evpn_segment import add_segment_bridge, no_segment_ok
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import DC, join, merge_base, tenant, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
VNI = 100
BD_RD = "10.0.0.1:100"
# the segment of r1's hostbond1, as its frr.conf has it
ESI = "03:44:38:39:ff:ff:01:00:00:01"
EAD_EVI_TAG = "[1]:[0]:"
EAD_ES_TAG = "[1]:[4294967295]:"
# hosts behind r2 that never send: static entries in r2's bridge
MAC1 = "00:00:5e:00:53:31"
MAC2 = "00:00:5e:00:53:32"
BD_ENTRY = ROOT + "/vpls[name='bd100']/domain[name='dc']"

# the base instance without a router-id: bgpd takes zebra's, 10.0.0.1
BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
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


def services(evpn, *vnis):
    """The domain dc and the tenant RED with bd100, its entry's evpn evpn, and
    a bridge domain without a device for each VNI of vnis."""
    vpls = [{"name": "bd100", "domain": [{"name": "dc", "evpn": evpn}]}]
    for vni in vnis:
        vpls.append(
            {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}
        )
    return join({MODULE: {"domain": [DC]}}, tenant("RED", vpls=vpls))


def add_vni(router, vni, vrf=None):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_silent_host(router, name, mac):
    "A static entry of mac on the dummy device name in br100."
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master br%d" % (name, VNI))
    router.cmd_raises("ip link set %s up" % name)
    router.cmd_raises("bridge fdb add %s dev %s master static" % (mac, name))


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "10.10.100.11/24", "via 10.10.100.1")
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
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    add_segment_bridge(r1, VNI, LO["r1"], "RED")
    add_vni(tgen.gears["r2"], VNI)
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master vb%d" % VNI)
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.load_frr_config(
        os.path.join(CWD, "rd_conflict_transition/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "rd_conflict_transition/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_json("show bgp neighbors 192.168.1.1 json")
    state = (out or {}).get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def nexthops_of(node):
    "The next hop addresses anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "nexthops" and isinstance(value, list):
                got += [n.get("ip") for n in value if isinstance(n, dict)]
            else:
                got += nexthops_of(value)
    elif isinstance(node, list):
        for value in node:
            got += nexthops_of(value)
    return got


def r1_rds_at_r2(tgen, kind, match):
    """The RDs of r1's routes of type kind at r2 whose prefix match()
    accepts: r1's by its VTEP address in the prefix or as the next hop.
    None where r2's bgpd did not answer (its answer counts its prefixes,
    numPrefix)."""
    out = tgen.gears["r2"].vtysh_json("show bgp l2vpn evpn route type %s json" % kind)
    if out is None or "numPrefix" not in out:
        return None
    rds = set()
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if not prefix.startswith("[") or not match(prefix):
                continue
            if LO["r1"] in prefix or LO["r1"] in nexthops_of(routes):
                rds.add(rd)
    return sorted(rds)


def ead_evi_rds(tgen):
    "The RDs of r1's EAD per EVI routes of the segment at r2."
    return r1_rds_at_r2(tgen, "ead", lambda p: p.startswith(EAD_EVI_TAG) and ESI in p)


def ead_es_rds(tgen):
    "The RDs of r1's EAD per ES routes of the segment at r2."
    return r1_rds_at_r2(tgen, "ead", lambda p: p.startswith(EAD_ES_TAG) and ESI in p)


def rt3_rds(tgen):
    "The RDs of r1's RT-3 routes at r2."
    return r1_rds_at_r2(tgen, "multicast", lambda p: True)


def rds_are(what, get, want):
    "A check: get() answers the RDs want."

    def check():
        got = get()
        if got is None:
            return "no answer of r2's bgpd"
        return (
            None if got == sorted(want) else "%s under %s, not %s" % (what, got, want)
        )

    return check


def zebra_mac_remote(r1, mac):
    "A check: r1's zebra has mac in VNI 100 as a remote MAC behind r2."

    def check():
        out = r1.vtysh_json("show evpn mac vni %d mac %s json" % (VNI, mac))
        if out is None:
            return "no answer of r1's zebra"
        entry = out.get(mac, {})
        if entry.get("type") == "remote" and entry.get("remoteVtep") == LO["r2"]:
            return None
        return "MAC %s in VNI %d at r1: %s" % (mac, VNI, entry or "absent")

    return check


def vni_has(r1, **fields):
    "A check: r1's bgpd shows VNI 100 with fields."

    def check():
        out = r1.vtysh_json("show bgp l2vpn evpn vni %d json" % VNI)
        if out is None:
            return "no answer of r1's bgpd"
        return topotest.json_cmp(out, fields)

    return check


def fragment_rds(r1):
    "The RDs of the fragments of r1's local ESs (show bgp l2vpn evpn es detail json)."

    def walk(node):
        rds = []
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "fragments" and isinstance(value, list):
                    rds += [f.get("rd") for f in value if isinstance(f, dict)]
                else:
                    rds += walk(value)
        elif isinstance(node, list):
            for value in node:
                rds += walk(value)
        return rds

    try:
        return walk(json.loads(r1.vtysh_cmd("show bgp l2vpn evpn es detail json")))
    except ValueError:
        return []


def zebra_log_size(r1):
    "The length of r1's zebra log now: where a later read starts."
    return len(r1.run("cat %s/zebra.log" % r1.gearlogdir))


def zebra_log_since(r1, at):
    "r1's zebra log from the length at on."
    return r1.run("cat %s/zebra.log" % r1.gearlogdir)[at:]


def macip(op, mac):
    "The start of zebra's debug line of a MAC route op (ADD, DEL) of VNI 100."
    return "MACIP %s VNI %d MAC %s" % (op, VNI, mac)


#
# the tests
#

FRAGMENT = {}


def test_bridge_domain_with_segment(tgen):
    """bd100 by its VNI: r2 has r1's RT-3 and the EAD per EVI route of the
    segment under 10.0.0.1:100; r1's zebra has r2's host MAC1."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(lambda: check_backend(r1), "bgpd is no backend")
    merge_base(r1, BASE)
    edits_ok(r1, with_base(services({"vni": VNI}), BASE))
    expect(lambda: check_session(tgen), "no session", count=90)
    add_silent_host(r2, "dummy1", MAC1)
    expect(rds_are("RT-3 of r1", lambda: rt3_rds(tgen), [BD_RD]), "no RT-3", count=90)
    expect(
        rds_are("EAD-EVI of r1", lambda: ead_evi_rds(tgen), [BD_RD]),
        "no EAD per EVI route",
        count=90,
    )
    expect(zebra_mac_remote(r1, MAC1), "r2's MAC1 not imported")

    def fragment():
        rds = [rd for rd in fragment_rds(r1) if rd and rd.startswith(LO["r1"] + ":")]
        if not rds:
            return "no ES fragment with an auto RD"
        FRAGMENT["rd"] = rds[0]
        return None

    expect(fragment, "no ES fragment")


def test_conflict_withdraws_and_keeps_imports(tgen):
    """bd100's RD is written as the automatic one of bd300: r2 loses the EAD
    per EVI route under 10.0.0.1:100 and the RT-3; bd100 stays live,
    r1's zebra keeps MAC1 and gets r2's new host MAC2. Between the commit
    and MAC2's import zebra got no delete of MAC1: what bd100 imported
    was neither withdrawn nor installed again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    rd = {"ipv4": {"administrator": LO["r1"], "assigned-number": 300}}
    at = zebra_log_size(r1)
    edits_ok(r1, with_base(services({"vni": VNI, "rd": rd}, 300), BASE))
    expect(
        rds_are("EAD-EVI of r1", lambda: ead_evi_rds(tgen), []),
        "the EAD per EVI route stays under the RD bd100 lost",
    )
    expect(
        rds_are("RT-3 of r1", lambda: rt3_rds(tgen), []),
        "the RT-3 stays under the RD bd100 lost",
    )
    expect(
        vni_has(
            r1,
            inKernel="True",
            modelReason="RD conflict",
            rdConflict={"rd": "10.0.0.1:300", "heldBy": "vpls bd300"},
        ),
        "bd100 not live in RD conflict",
    )
    expect(zebra_mac_remote(r1, MAC1), "r1 dropped r2's MAC1 with its RD")
    add_silent_host(r2, "dummy2", MAC2)
    expect(zebra_mac_remote(r1, MAC2), "r1 imports nothing while in RD conflict")

    def window_logged():
        log = zebra_log_since(r1, at)
        return None if macip("ADD", MAC2) in log else "MAC2's add not logged yet"

    expect(window_logged, "zebra did not log MAC2's add")
    log = zebra_log_since(r1, at)
    assert macip("DEL", MAC1) not in log, "MAC1 withdrawn through the conflict:\n%s" % (
        "\n".join(line for line in log.splitlines() if MAC1 in line)
    )


def test_takes_the_number_of_the_segment(tgen):
    """bd100's rd auto-index is the number of the segment's fragment: r2 has
    bd100's RT-3 and EAD per EVI route under that RD, the segment's EAD per
    ES route under another one of r1 alone; both MACs stay."""
    r1 = tgen.gears["r1"]
    index = int(FRAGMENT["rd"].split(":")[1])
    edits_ok(r1, with_base(services({"vni": VNI, "rd": {"auto-index": index}}), BASE))
    expect(
        rds_are("RT-3 of r1", lambda: rt3_rds(tgen), [FRAGMENT["rd"]]),
        "bd100 does not originate under the segment's number",
        count=90,
    )
    expect(vni_has(r1, inKernel="True", modelReason="none"), "bd100 blocked")
    expect(
        rds_are("EAD-EVI of r1", lambda: ead_evi_rds(tgen), [FRAGMENT["rd"]]),
        "the EAD per EVI route is not under bd100's RD",
    )

    def moved():
        rds = ead_es_rds(tgen)
        if rds is None:
            return "no answer of r2's bgpd"
        if len(rds) != 1 or rds[0] == FRAGMENT["rd"]:
            return "EAD per ES route of the segment under %s" % rds
        return None

    expect(moved, "the segment did not give its number to bd100")
    for mac in (MAC1, MAC2):
        expect(zebra_mac_remote(r1, mac), "r1 lost r2's %s" % mac)


def test_segment_removed(tgen):
    """The segment is removed: bd100 keeps its number, r2 has its RT-3 under
    it and no EAD route of r1; both MACs stay."""
    r1 = tgen.gears["r1"]
    no_segment_ok(r1, "hostbond1")
    for what, get in (("EAD-EVI", ead_evi_rds), ("EAD per ES", ead_es_rds)):
        expect(
            rds_are("%s of r1" % what, lambda get=get: get(tgen), []),
            "an %s route without the segment" % what,
            count=90,
        )
    expect(
        rds_are("RT-3 of r1", lambda: rt3_rds(tgen), [FRAGMENT["rd"]]),
        "bd100 left its number with the segment",
    )
    for mac in (MAC1, MAC2):
        expect(zebra_mac_remote(r1, mac), "r1 lost r2's %s" % mac)


def test_rd_back_to_the_vni(tgen):
    """bd100's rd removed: it has 100 again and originates under
    10.0.0.1:100 alone; both MACs stay."""
    r1 = tgen.gears["r1"]
    edits_ok(r1, with_base(services({"vni": VNI}), BASE))
    expect(vni_has(r1, inKernel="True", modelReason="none"), "bd100 blocked")
    expect(rds_are("RT-3 of r1", lambda: rt3_rds(tgen), [BD_RD]), "no RT-3 back")
    for mac in (MAC1, MAC2):
        expect(zebra_mac_remote(r1, mac), "r1 lost r2's %s" % mac)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
