#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An IP-VRF of a model bgpd (r1: zebra, mgmtd, bgpd --model) that loses its
RD to another holder: its IP prefix routes (RT-5) are withdrawn under the
RD it had, it keeps what it imported and goes on importing, seen at the
peer r2 and in r1's routing table of the VRF. bgpd shows the
conflict on the L3VNI (`show bgp l2vpn evpn vni 4001 json`: modelReason,
rdConflict with the RD and its holder).

r1 has the tenant RED with its L3VNI 4001 (vxlan4001 in br4001, the subnet
10.10.1.0/24 on red1) and bd100 (VNI 100, br100 in VRF RED) with
hostbond1, the Ethernet segment es-id 1: the segment has a fragment with
an automatic RD of r1's router ID. r2 is a VTEP of RED that
redistributes its connected subnets of RED into EVPN, which r1 imports.

RED is given the configured RD 10.0.0.1:100, the automatic RD of bd100:
bgpd runs with zebra's router ID, so the commit accepts it, RED is in RD
conflict, and both forms of `show bgp vrf RED vni` say it has no RD. It is
removed again: RED originates under 10.0.0.1:4001 again. RED's rd
auto-index is the number of the segment's fragment: RED originates under
it and the segment has another number. Then, back at 10.0.0.1:4001 and
with r1's vxlan4001 deleted (RED has no L3VNI), the auto-index is set to
a free index: RED's RD in both forms is the one of the new index.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, DC, ipvrf_tenant, join, merge_base, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
RED_NET = "10.10.1.0"
RED_RD = "10.0.0.1:4001"
R2_NETS = ("10.20.1.0/24", "10.20.2.0/24")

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

# the tenant's BGP: its connected subnets as routes of the VRF
REDISTRIBUTE = {
    "address-family": {"ipv4-unicast": {"redistribute": [{"protocol": "connected"}]}}
}


def services(rd=None):
    "The domain dc and RED with its IP-VRF (rd: its rd container) and bd100."
    ipvrf = {"l3vni": 4001, "ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    if rd:
        ipvrf["rd"] = rd
    bd100 = {"name": "bd100", "domain": [{"name": "dc", "evpn": {"vni": 100}}]}
    red = ipvrf_tenant("RED", None, ipvrf, REDISTRIBUTE, [bd100])
    return join({MODULE: {"domain": [DC]}}, red)


def add_vni(router, vni, vrf):
    "A traditional VXLAN device for vni in a bridge br<vni> of vrf."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_subnet(router, name, address):
    "A dummy device name in RED with address: a connected subnet of RED."
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master RED" % name)
    router.cmd_raises("ip addr add %s dev %s" % (address, name))
    router.cmd_raises("ip link set %s up" % name)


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
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        router.cmd_raises("ip link add RED type vrf table 10")
        router.cmd_raises("ip link set RED up")
        add_vni(router, 4001, "RED")
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    add_vni(r1, 100, "RED")
    add_subnet(r1, "red1", "10.10.1.1/24")
    add_subnet(r2, "red2", "10.20.1.1/24")
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br100")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_rd_held/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    r2.load_frr_config(
        os.path.join(CWD, "ipvrf_rd_held/r2/frr.conf"),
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


def vtysh_json(router, cmd):
    """The JSON object of cmd at router; None where the reply is no JSON
    object: no answer is no empty table, a check that reads None fails."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def check_session(tgen):
    out = vtysh_json(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json") or {}
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backend(r1):
    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out

    return check


def rt5_rds(tgen, want):
    "A check: r1's RT-5 of RED_NET is at r2 under exactly the RDs want."

    def check():
        out = vtysh_json(tgen.gears["r2"], "show bgp l2vpn evpn route type prefix json")
        if out is None or "numPrefix" not in out:
            return "no answer of r2's bgpd"
        key = "[5]:[0]:[24]:[%s]" % RED_NET
        got = sorted(
            rd for rd, entry in out.items() if isinstance(entry, dict) and key in entry
        )
        return None if got == sorted(want) else "RED's subnet at r2 under %s" % got

    return check


def r1_red_has(r1, prefixes):
    "A check: r1's routing table of RED has each of prefixes from BGP."

    def check():
        out = vtysh_json(r1, "show ip route vrf RED json")
        if out is None:
            return "no answer of r1's zebra"
        missing = [
            p
            for p in prefixes
            if not any(e.get("protocol") == "bgp" for e in out.get(p, []))
        ]
        return "r1's RED without %s" % missing if missing else None

    return check


def l3vni_has(r1, **fields):
    "A check: r1's bgpd shows the L3VNI 4001 with fields."

    def check():
        out = vtysh_json(r1, "show bgp l2vpn evpn vni 4001 json")
        if out is None:
            return "no answer of r1's bgpd"
        return topotest.json_cmp(out, fields)

    return check


def vrf_rd_text(r1):
    "The RD line of `show bgp vrf RED vni` at r1, None where there is none."
    for line in r1.vtysh_cmd("show bgp vrf RED vni").splitlines():
        if line.strip().startswith("RD:"):
            return line.strip()[len("RD:") :].strip()
    return None


def vrf_rd_is(r1, rd):
    """A check: both forms of `show bgp vrf RED vni` at r1 show the RD rd,
    or no RD where rd is None."""

    def check():
        out = vtysh_json(r1, "show bgp vrf RED vni json")
        if out is None or out.get("type") != "L3":
            return "no answer of r1's bgpd: %s" % out
        if rd is None:
            if "rd" in out or "rdNone" not in out:
                return "RED has an RD in the JSON: %s" % out
        elif out.get("rd") != rd:
            return "RED's RD in the JSON: %s" % out
        text = vrf_rd_text(r1)
        if text is None:
            return "no RD line in the text form"
        if rd is None and not text.startswith("none, "):
            return "RED has an RD in the text form: %s" % text
        if rd is not None and text != rd:
            return "RED's RD in the text form: %s" % text
        return None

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
        out = json.loads(r1.vtysh_cmd("show bgp l2vpn evpn es detail json"))
    except ValueError:
        return []
    return walk(out)


#
# the tests
#

FRAGMENT = {}


def test_ip_vrf_live(tgen):
    """RED live: its subnet at r2 under 10.0.0.1:4001, r2's subnet in r1's
    RED, the segment has a fragment with an automatic RD."""
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend")
    merge_base(r1, BASE)
    edits_ok(r1, with_base(services(), BASE))
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(rt5_rds(tgen, [RED_RD]), "RED's subnet", count=90)
    expect(r1_red_has(r1, R2_NETS[:1]), "r2's subnet not imported", count=90)
    expect(l3vni_has(r1, modelL3vpn="RED", modelReason="none"), "RED's state")

    def fragment():
        rds = [rd for rd in fragment_rds(r1) if rd and rd.startswith(LO["r1"] + ":")]
        if not rds:
            return "no ES fragment with an automatic RD"
        FRAGMENT["rd"] = rds[0]
        return None

    expect(fragment, "no ES fragment", count=90)


def test_conflict_withdraws_and_keeps_imports(tgen):
    """RED's RD is written as bd100's automatic one: RED's subnet gone at
    r2, the L3VNI shows the conflict with the RD and its holder, r1's RED
    keeps r2's subnet and imports r2's new one."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    rd = {"ipv4": {"administrator": LO["r1"], "assigned-number": 100}}
    edits_ok(r1, with_base(services(rd), BASE))
    expect(rt5_rds(tgen, []), "RED's subnet stays at r2 under the RD RED lost")
    expect(
        l3vni_has(
            r1,
            modelReason="RD conflict",
            rdConflict={"rd": "10.0.0.1:100", "heldBy": "vpls bd100"},
        ),
        "RED's L3VNI does not show its conflict",
    )
    expect(vrf_rd_is(r1, None), "RED shows an RD in conflict")
    expect(r1_red_has(r1, R2_NETS[:1]), "r1 dropped r2's subnet with its RD")
    add_subnet(r2, "red3", "10.20.2.1/24")
    expect(r1_red_has(r1, R2_NETS), "r1 imports nothing while in RD conflict")


def test_conflict_ends(tgen):
    """RED's rd removed: RED's subnet under 10.0.0.1:4001 again, no
    conflict shown, both of r2's subnets kept."""
    r1 = tgen.gears["r1"]
    edits_ok(r1, with_base(services(), BASE))
    expect(l3vni_has(r1, modelReason="none", rdConflict=None), "RED still blocked")
    expect(rt5_rds(tgen, [RED_RD]), "RED's subnet back")
    expect(r1_red_has(r1, R2_NETS), "r1 lost r2's subnets")
    expect(vrf_rd_is(r1, RED_RD), "RED's RD shown")


def test_takes_the_number_of_the_segment(tgen):
    """RED's rd auto-index is the number of the segment's fragment: RED's
    subnet at r2 under it, the fragment has another number, both of r2's
    subnets kept. It is removed: RED is under 10.0.0.1:4001 again."""
    r1 = tgen.gears["r1"]
    index = int(FRAGMENT["rd"].split(":")[1])
    try:
        edits_ok(r1, with_base(services({"auto-index": index}), BASE))
        expect(rt5_rds(tgen, [FRAGMENT["rd"]]), "RED is not under the segment's number")
        expect(l3vni_has(r1, modelReason="none", rdConflict=None), "RED blocked")
        expect(vrf_rd_is(r1, FRAGMENT["rd"]), "RED's RD shown")

        def moved():
            rds = [
                rd for rd in fragment_rds(r1) if rd and rd.startswith(LO["r1"] + ":")
            ]
            if len(rds) != 1 or rds[0] == FRAGMENT["rd"]:
                return "RDs of the segment's fragments: %s" % rds
            return None

        expect(moved, "the segment did not give its number to RED")
        expect(r1_red_has(r1, R2_NETS), "r1 lost r2's subnets")
    finally:
        edits_ok(r1, with_base(services(), BASE))
    expect(rt5_rds(tgen, [RED_RD]), "RED's subnet back")


def add_vxlan4001(r1):
    "r1's vxlan4001 in br4001 again, up."
    r1.cmd_raises(
        "ip link add vxlan4001 type vxlan id 4001 dstport 4789 local %s nolearning"
        % LO["r1"]
    )
    r1.cmd_raises("ip link set vxlan4001 master br4001 addrgenmode none")
    r1.cmd_raises("ip link set vxlan4001 up")


def test_index_edit_without_l3vni(tgen):
    """r1's vxlan4001 deleted: RED has no L3VNI, its RD stays shown. Its
    auto-index set to a free index: both forms show the RD of the new
    index, not the one of the index before. The device back and the
    index removed: RED's subnet at r2 under 10.0.0.1:4001 again."""
    r1 = tgen.gears["r1"]
    index = 4097
    taken = [rd for rd in fragment_rds(r1) if rd]
    assert "%s:%d" % (LO["r1"], index) not in taken, taken
    r1.cmd_raises("ip link del vxlan4001")
    try:
        expect(l3vni_gone(r1), "RED keeps its L3VNI")
        expect(vrf_rd_is(r1, RED_RD), "RED's RD without its L3VNI")
        edits_ok(r1, with_base(services({"auto-index": index}), BASE))
        expect(
            vrf_rd_is(r1, "%s:%d" % (LO["r1"], index)),
            "RED shows the RD of the index before",
        )
    finally:
        edits_ok(r1, with_base(services(), BASE))
        if "yes" not in r1.cmd("ip link show vxlan4001 >/dev/null 2>&1 && echo yes"):
            add_vxlan4001(r1)
    expect(rt5_rds(tgen, [RED_RD]), "RED's subnet back")
    expect(vrf_rd_is(r1, RED_RD), "RED's RD shown again")


def l3vni_gone(r1):
    "A check: r1's bgpd shows RED without an L3VNI."

    def check():
        out = vtysh_json(r1, "show bgp vrf RED vni json")
        if out is None or out.get("type") != "L3":
            return "no answer of r1's bgpd: %s" % out
        return None if out.get("vni") == "N/A" else "RED's L3VNI: %s" % out.get("vni")

    return check


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
