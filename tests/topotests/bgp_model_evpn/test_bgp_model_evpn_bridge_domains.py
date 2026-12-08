#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
With a model bgpd (r1: zebra, mgmtd, bgpd
--model): the domain and the L2VNIs of the bridge domains from the tree.

r2 is a classic VTEP with advertise-all-vni and every VNI, the observer:
r1's routes are read in r2's EVPN table (by RD) and r1 as a remote VTEP of
a VNI in r2's zebra. r1 has the tenant RED (VRF RED) with the bridge
domains bd100, bd200 and bd300 (VNIs 100, 200, 300; br100 to br300 in VRF
RED, vxlan300 with a multicast group: never an RT-3). h1 sits behind r1's
br100 on hostbond1, an Ethernet segment (es-id 1).

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys
import re

import pytest
from lib import topotest
from lib.evpn import evpn_zebra_replay_ask
from lib.mgmt_apply_order import deliver
from lib.mgmt_edit import config, edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
H1 = "10.10.100.11"
# a host that never sends: a static entry in r1's bridge
SILENT_MAC = "00:00:5e:00:53:21"
LOCAL_MAC = "00:00:5e:00:53:11"
DOMAIN = ROOT + "/domain[name='dc']"
L3VPN = ROOT + "/l3vpn[name='RED']"


def bd_entry(vni):
    return L3VPN + "/vpls[name='bd%d']/domain[name='dc']" % vni


BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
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


def services(vnis, domain_evpn=None):
    "The domain dc and the tenant RED with a bridge domain per VNI."
    domain = {"name": "dc", "transport": {"vxlan": {}}}
    if domain_evpn:
        domain["evpn"] = domain_evpn
    return {
        MODULE: {
            "domain": [domain],
            "l3vpn": [
                {
                    "name": "RED",
                    "vpls": [
                        {
                            "name": "bd%d" % vni,
                            "domain": [{"name": "dc", "evpn": {"vni": vni}}],
                        }
                        for vni in vnis
                    ],
                }
            ],
        }
    }


def add_vni(router, vni, vrf=None, group=None):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    dev = "local %s" % LO[router.name]
    if group:
        dev += " group %s dev %s-eth0" % (group, router.name)
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 %s nolearning"
        % (vni, vni, dev)
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "%s/24" % H1, "via 10.10.100.1")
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
    for vni in (100, 200):
        add_vni(r1, vni, "RED")
    add_vni(r1, 300, "RED", group="239.1.1.3")
    for vni in (100, 200, 300):
        add_vni(tgen.gears["r2"], vni)
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br100")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.load_frr_config(
        os.path.join(CWD, "bridge_domains/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "bridge_domains/r2/frr.conf"))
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


def r1_routes_at_r2(tgen, kind, needle=None):
    """r1's routes of type kind (multicast, macip) in r2's EVPN table:
    {rd: [(prefix, extended communities)]}, the prefixes holding needle
    (default: r1's VTEP address)."""
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type %s json" % kind, isjson=True
    )
    needle = needle or LO["r1"]
    found = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if not prefix.startswith("[") or needle not in prefix:
                continue
            found.setdefault(rd, []).append((prefix, ecoms_of(routes)))
    return found


def ecoms_of(node):
    "The extended community strings anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "extendedCommunity" and isinstance(value, dict):
                got.append(value.get("string", ""))
            else:
                got += ecoms_of(value)
    elif isinstance(node, list):
        for value in node:
            got += ecoms_of(value)
    return got


def rt3_rds(tgen, rds):
    "A check: r1's RT-3 routes at r2 are under exactly the RDs rds."

    def check():
        got = sorted(r1_routes_at_r2(tgen, "multicast"))
        return (
            None if got == sorted(rds) else "RT-3 of r1 under %s, not %s" % (got, rds)
        )

    return check


def r1_vtep_at_r2(tgen, vni, present):
    "A check: r2's zebra has r1 as a remote VTEP of vni (an RT-3 of r1), or not."

    def check():
        out = tgen.gears["r2"].vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
        vteps = [v.get("ip") for v in out.get("remoteVteps", [])]
        if (LO["r1"] in vteps) == present:
            return None
        return "VNI %d at r2: remote VTEPs %s" % (vni, vteps)

    return check


def bgp_vni(r1, vni):
    "r1's bgpd on the VNI (show bgp l2vpn evpn vni N json), {} if it has none."
    return r1.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)


def vni_has(r1, vni, **fields):
    "A check: r1's bgpd shows vni with fields."

    def check():
        return topotest.json_cmp(bgp_vni(r1, vni), fields)

    return check


def vni_rts(r1, vni, key, want):
    "A check: the route targets key (importRts, exportRts) of vni are want."

    def check():
        got = sorted(bgp_vni(r1, vni).get(key, []))
        return (
            None
            if got == sorted(want)
            else "VNI %d %s %s, not %s" % (vni, key, got, want)
        )

    return check


def state_lines(r1):
    "The lines of bgpd's running state, stripped."
    return [l.strip() for l in r1.vtysh_cmd("show bgp state-text").splitlines()]


def state_has(r1, line, present=True):
    "A check: bgpd's state text has line (stripped), or not."

    def check():
        has = line in state_lines(r1)
        return (
            None
            if has == present
            else "state text %s %r"
            % (
                "lacks" if present else "has",
                line,
            )
        )

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def bd_data(vni, evpn):
    "The tree of bd<vni>'s entry of the domain with evpn."
    vpls = {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": evpn}]}
    return {MODULE: {"l3vpn": [{"name": "RED", "vpls": [vpls]}]}}


def merge_bd(r1, vni, evpn):
    """Merge evpn into bd<vni>'s entry of the domain. A merge's data is the
    node its path names: the tree from the module's top goes to ROOT."""
    edit_ok(r1, "merge", ROOT, bd_data(vni, evpn))


def merge_domain_evpn(r1, evpn):
    "Merge evpn into the domain's evpn, at ROOT as merge_bd()."
    edit_ok(r1, "merge", ROOT, {MODULE: {"domain": [{"name": "dc", "evpn": evpn}]}})


#
# the tests
#


def test_base_instance_and_session(tgen):
    "The BGP of l3vpn default and its neighbor r2: no EVPN without a domain."
    r1 = tgen.gears["r1"]
    expect(lambda: check_backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    expect(lambda: check_session(tgen), "no session")
    expect(rt3_rds(tgen, []), "r1 sends RT-3 without a domain")


@pytest.mark.parametrize("order", [("bgpd", "zebra"), ("zebra", "bgpd")])
def test_domain_and_bridge_domains_in_one_commit(tgen, order):
    """The domain and three bridge domains in one commit, bgpd or zebra
    applying first: EVPN goes on in both, the full replay brings the VNIs,
    r2 has r1's RT-3 of 100 and 200 under their auto RDs (router-id:VNI);
    300 floods by its multicast group, no RT-3. The services removed (the
    BGP of l3vpn default stays): r2 loses them."""
    r1 = tgen.gears["r1"]
    with deliver(r1, list(order), [("merge", ROOT, services((100, 200, 300)))]):
        pass
    expect(rt3_rds(tgen, ["10.0.0.1:100", "10.0.0.1:200"]), "RT-3 of 100 and 200")
    expect(r1_vtep_at_r2(tgen, 100, True), "r1 is no VTEP of 100 at r2")
    expect(r1_vtep_at_r2(tgen, 300, False), "r1 floods 300 by RT-3")
    expect(vni_has(r1, 100, inKernel="True", modelReason="none"), "100 not live")
    edit_ok(r1, "replace", ROOT, with_base(None, BASE))
    expect(rt3_rds(tgen, []), "RT-3 of r1 stays after the services went")
    expect(
        lambda: None if "vni" not in bgp_vni(r1, 100) else bgp_vni(r1, 100),
        "VNI 100 stays",
    )


@pytest.mark.parametrize("order", [("bgpd", "zebra"), ("zebra", "bgpd")])
def test_silent_host_of_a_bridge_domain_declared_later(tgen, order):
    """EVPN is on with bd200. A host behind br100 sends nothing: its MAC is
    a static entry of r1's bridge before the commit. bd100 declared on the
    running r1, either daemon first: zebra's add of VNI 100 and its MAC are
    either dropped (zebra first, no object yet) or not sent yet (bgpd
    first); the object's replay brings them. r2 has the host's RT-2 under
    the final RD. bd100 removed: the RT-2 goes."""
    r1 = tgen.gears["r1"]
    # replace, not merge: the case before leaves bd100 declared
    edit_ok(r1, "replace", ROOT, with_base(services((200,)), BASE))
    expect(rt3_rds(tgen, ["10.0.0.1:200"]), "EVPN not on with bd200")
    r1.cmd("bridge fdb del %s dev hostbond1 master static" % SILENT_MAC)
    r1.cmd_raises("bridge fdb add %s dev hostbond1 master static" % SILENT_MAC)
    with deliver(r1, list(order), [("merge", ROOT, services((100, 200)))]):
        pass

    def rt2_of_host():
        got = sorted(r1_routes_at_r2(tgen, "macip", SILENT_MAC))
        return None if got == ["10.0.0.1:100"] else "the host's RT-2 under %s" % got

    expect(rt2_of_host, "the silent host is not at r2")
    edit_ok(r1, "remove", L3VPN + "/vpls[name='bd100']")
    expect(
        lambda: None
        if not r1_routes_at_r2(tgen, "macip", SILENT_MAC)
        else r1_routes_at_r2(tgen, "macip", SILENT_MAC),
        "the host's RT-2 stays",
    )
    edit_ok(r1, "merge", ROOT, services((100, 200)))
    expect(rt2_of_host, "the silent host is not back at r2")


def test_rd_configured_index_and_vni(tgen):
    """bd100's RD: configured (as2), configured type 1 of the router-id
    (it claims its index), rd auto-index, unset (the VNI). Each RD at r2
    alone, the old one gone; bgpd's state text has the configured RD."""
    r1 = tgen.gears["r1"]
    steps = [
        ({"as2": {"administrator": 65000, "assigned-number": 7}}, "65000:7"),
        ({"ipv4": {"administrator": "10.0.0.1", "assigned-number": 8}}, "10.0.0.1:8"),
        ({"auto-index": 9}, "10.0.0.1:9"),
    ]
    for rd, text in steps:
        # one commit: the RD in place goes, the next comes
        edits_ok(
            r1,
            [
                ("remove", bd_entry(100) + "/evpn/rd", None),
                ("merge", ROOT, bd_data(100, {"vni": 100, "rd": rd})),
            ],
        )
        expect(rt3_rds(tgen, [text, "10.0.0.1:200"]), "RT-3 of 100 under %s" % text)
        expect(vni_has(r1, 100, rd=text), "bgpd's RD of 100")
        expect(
            state_has(r1, "rd %s" % text, "auto-index" not in rd),
            "the state text of the RD",
        )
    edit_ok(r1, "remove", bd_entry(100) + "/evpn/rd")
    expect(rt3_rds(tgen, ["10.0.0.1:100", "10.0.0.1:200"]), "RT-3 of 100 back by VNI")


def test_route_targets_and_auto_modes(tgen):
    """bd100's route targets: a manual export alone (if-no-manual: no auto
    RT), with auto always, never without a manual one (none), removed (the
    auto RT); a wildcard import beside the auto one with always. r2 sees
    the export route targets on r1's RT-3."""
    r1 = tgen.gears["r1"]
    rt = L3VPN + "/vpls[name='bd100']/domain[name='dc']/evpn/route-target"
    manual = {"as2": [{"global-admin": 65000, "local-admin": 1111}]}
    merge_bd(r1, 100, {"vni": 100, "route-target": {"export": manual}})
    expect(vni_rts(r1, 100, "exportRts", ["65000:1111"]), "manual export")

    def r2_sees(rt_text, present=True):
        def check():
            ecoms = [
                e
                for p in r1_routes_at_r2(tgen, "multicast").get("10.0.0.1:100", [])
                for e in p[1]
            ]
            has = any(rt_text in e.split() for e in ecoms)
            return None if has == present else "RT-3 of 100 at r2: %s" % ecoms

        return check

    expect(r2_sees("RT:65000:1111"), "the manual RT at r2")
    expect(r2_sees("RT:65000:100", False), "the auto RT with a manual one at r2")
    merge_bd(
        r1,
        100,
        {"vni": 100, "route-target": {"export": {"auto-route-target": "always"}}},
    )
    expect(vni_rts(r1, 100, "exportRts", ["65000:1111", "65000:100"]), "always")
    edit_ok(r1, "remove", rt)
    merge_bd(
        r1,
        100,
        {"vni": 100, "route-target": {"export": {"auto-route-target": "never"}}},
    )
    expect(vni_rts(r1, 100, "exportRts", []), "never without a manual RT")
    edit_ok(r1, "remove", rt)
    merge_bd(
        r1,
        100,
        {
            "vni": 100,
            "route-target": {
                "import": {
                    "any-global-admin": [{"local-admin": 1111}],
                    "auto-route-target": "always",
                }
            },
        },
    )
    expect(
        vni_rts(r1, 100, "importRts", ["*:1111", "*:100"]), "wildcard and auto import"
    )
    edit_ok(r1, "remove", rt)
    expect(vni_rts(r1, 100, "exportRts", ["65000:100"]), "the auto RT back")
    expect(vni_rts(r1, 100, "importRts", ["*:100"]), "the auto import back")
    expect(r2_sees("RT:65000:100"), "the auto RT at r2")


def test_auto_route_target_formats(tgen):
    """The domain's format rfc8365 for both VNIs, bd200 overriding its
    export with as-vni: opposite formats on two VNIs. The RFC 8365
    value: AS:(0x10000000 + VNI). Unset: as-vni again."""
    r1 = tgen.gears["r1"]
    merge_domain_evpn(r1, {"auto-route-target-format": "rfc8365"})
    merge_bd(
        r1,
        200,
        {
            "vni": 200,
            "route-target": {"export": {"auto-route-target-format": "as-vni"}},
        },
    )
    expect(vni_rts(r1, 100, "exportRts", ["65000:%d" % (0x10000000 + 100)]), "rfc8365")
    expect(vni_rts(r1, 200, "exportRts", ["65000:200"]), "as-vni of bd200")
    edit_ok(r1, "remove", DOMAIN + "/evpn/auto-route-target-format")
    edit_ok(r1, "remove", bd_entry(200) + "/evpn/route-target")
    expect(vni_rts(r1, 100, "exportRts", ["65000:100"]), "as-vni again")


def test_flooding(tgen):
    """Flooding disable at bd100 with head-end replication at the domain:
    no RT-3 of 100, 200 stays; disable at the domain: none of 200 either;
    bd100's own head-end replication over the domain's disable; unset:
    both back. 300 (multicast group) never has one."""
    r1 = tgen.gears["r1"]
    merge_bd(r1, 100, {"vni": 100, "flooding": "disable"})
    merge_domain_evpn(r1, {"flooding": "head-end-replication"})
    expect(r1_vtep_at_r2(tgen, 100, False), "bd100 floods")
    expect(r1_vtep_at_r2(tgen, 200, True), "bd200 does not flood")
    merge_domain_evpn(r1, {"flooding": "disable"})
    expect(r1_vtep_at_r2(tgen, 200, False), "bd200 floods with the domain's disable")
    merge_bd(r1, 100, {"vni": 100, "flooding": "head-end-replication"})
    expect(r1_vtep_at_r2(tgen, 100, True), "bd100's own flooding")
    edit_ok(r1, "remove", DOMAIN + "/evpn/flooding")
    edit_ok(r1, "remove", bd_entry(100) + "/evpn/flooding")
    for vni in (100, 200):
        expect(r1_vtep_at_r2(tgen, vni, True), "%d does not flood again" % vni)
    expect(r1_vtep_at_r2(tgen, 300, False), "300 floods by RT-3")


def test_mac_vrf_site_of_origin(tgen):
    "The domain's SoO on r1's RT-3 at r2, then unset: gone."
    r1 = tgen.gears["r1"]

    def soo_at_r2(present):
        def check():
            ecoms = [
                e
                for p in r1_routes_at_r2(tgen, "multicast").get("10.0.0.1:100", [])
                for e in p[1]
            ]
            has = any("SoO:65000:55" in e.split() for e in ecoms)
            return None if has == present else "RT-3 of 100 at r2: %s" % ecoms

        return check

    merge_domain_evpn(
        r1,
        {"mac-vrf-site-of-origin": {"as2": {"global-admin": 65000, "local-admin": 55}}},
    )
    expect(soo_at_r2(True), "no SoO at r2")
    expect(state_has(r1, "mac-vrf soo 65000:55"), "bgpd's SoO")
    edit_ok(r1, "remove", DOMAIN + "/evpn/mac-vrf-site-of-origin")
    expect(soo_at_r2(False), "the SoO stays at r2")


# (leaf of multihoming, value, the line of bgpd's state text)
MH = [
    ("ead-evi-receive", "disable", "disable-ead-evi-rx"),
    ("ead-evi-send", "disable", "disable-ead-evi-tx"),
    ("es-host-routes-use-nexthop-group", "disable", "no use-es-l3nhg"),
    ("ead-es-route-evi-limit", 64, "ead-es-frag evi-limit 64"),
]


@pytest.mark.parametrize("leaf,value,line", MH, ids=[m[0] for m in MH])
def test_multihoming_knobs(tgen, leaf, value, line):
    """Each knob written (bgpd holds it), then its default written (as
    unset), then unset."""
    r1 = tgen.gears["r1"]
    merge_domain_evpn(r1, {"multihoming": {leaf: value}})
    expect(state_has(r1, line), "bgpd does not hold %s" % leaf)
    default = 128 if leaf == "ead-es-route-evi-limit" else "enable"
    merge_domain_evpn(r1, {"multihoming": {leaf: default}})
    expect(state_has(r1, line, False), "%s %s" % (leaf, default))
    edit_ok(r1, "remove", DOMAIN + "/evpn/multihoming")
    expect(state_has(r1, line, False), "%s unset" % leaf)


def test_duplicate_address_detection(tgen):
    "DAD as one set: bgpd holds the tree's (zebra applies it); unset."
    r1 = tgen.gears["r1"]
    dad = DOMAIN + "/evpn/duplicate-address-detection"
    merge_domain_evpn(r1, {"duplicate-address-detection": {"max-moves": 10}})
    expect(state_has(r1, "dup-addr-detection max-moves 10 time 180"), "max-moves")
    merge_domain_evpn(r1, {"duplicate-address-detection": {"detect": "disable"}})
    expect(state_has(r1, "no dup-addr-detection"), "detect disable")
    edit_ok(r1, "remove", dad)
    expect(state_has(r1, "no dup-addr-detection", False), "detect unset")
    expect(state_has(r1, "dup-addr-detection max-moves 10 time 180", False), "unset")


def es_fragment_rds(r1):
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

    return walk(json.loads(r1.vtysh_cmd("show bgp l2vpn evpn es detail json") or "{}"))


def test_rd_index_conflict_with_es_fragment(tgen):
    """An ES fragment holds an index; bd200's rd auto-index takes it: bd200
    stays live but originates nothing (rdConflict, no RT-3 of 200 at r2).
    The ES goes: the fragment releases the index, bd200 claims it and
    originates under it."""
    r1 = tgen.gears["r1"]
    holder = {}

    def fragment():
        rds = [rd for rd in es_fragment_rds(r1) if rd and rd.startswith("10.0.0.1:")]
        if not rds:
            return "no ES fragment with an auto RD"
        holder["rd"] = rds[0]
        return None

    expect(fragment, "no ES fragment")
    index = int(holder["rd"].split(":")[1])
    merge_bd(r1, 200, {"vni": 200, "rd": {"auto-index": index}})
    expect(
        vni_has(
            r1,
            200,
            inKernel="True",
            modelReason="RD conflict",
            rdConflict={"rd": holder["rd"], "heldBy": "an ES fragment"},
        ),
        "bd200 not blocked",
    )
    expect(r1_vtep_at_r2(tgen, 200, False), "bd200 published under a held RD")
    config(r1, "configure terminal\ninterface hostbond1\nno evpn mh es-id 1\n")
    expect(vni_has(r1, 200, inKernel="True", modelReason="none"), "bd200 still blocked")
    expect(
        rt3_rds(tgen, ["10.0.0.1:100", holder["rd"]]), "bd200 not under its RD at r2"
    )
    config(r1, "configure terminal\ninterface hostbond1\nevpn mh es-id 1\n")
    edit_ok(r1, "remove", bd_entry(200) + "/evpn/rd")
    expect(rt3_rds(tgen, ["10.0.0.1:100", "10.0.0.1:200"]), "bd200 back by its VNI")


def test_svi_moved_to_another_vrf_and_back(tgen):
    """br200, the SVI of bd200, leaves VRF RED: zebra's add names another
    VRF than the tenant's, bd200 is not published (modelReason wrong VRF,
    r2 loses r1 in 200 and the RT-2 of a silent host behind br200); back in
    RED, zebra's add makes it live again and its replay brings the silent
    host, whose bridge entry never changed: r2 has its RT-2 again."""
    r1 = tgen.gears["r1"]
    silent = "00:00:5e:00:53:22"

    def rt2_of_host(rds):
        def check():
            got = sorted(r1_routes_at_r2(tgen, "macip", silent))
            return None if got == rds else "the host's RT-2 under %s" % got

        return check

    r1.cmd_raises("ip link add dummy200 type dummy")
    r1.cmd_raises("ip link set dummy200 master br200")
    r1.cmd_raises("ip link set dummy200 up")
    r1.cmd_raises("bridge fdb add %s dev dummy200 master static" % silent)
    expect(rt2_of_host(["10.0.0.1:200"]), "the silent host of br200 is not at r2")
    r1.cmd_raises("ip link set br200 nomaster")
    expect(vni_has(r1, 200, inKernel="False", modelReason="wrong VRF"), "bd200 live")
    expect(r1_vtep_at_r2(tgen, 200, False), "r1 stays a VTEP of 200 at r2")
    expect(rt2_of_host([]), "the silent host stays at r2")
    r1.cmd_raises("ip link set br200 master RED")
    expect(vni_has(r1, 200, inKernel="True", modelReason="none"), "bd200 not back")
    expect(r1_vtep_at_r2(tgen, 200, True), "r1 is no VTEP of 200 at r2 again")
    expect(rt2_of_host(["10.0.0.1:200"]), "the silent host is not back at r2")
    r1.cmd_raises("ip link del dummy200")


def test_device_deleted_and_made_again(tgen):
    """The VXLAN device of bd200 goes: zebra deletes the VNI, bd200 stays
    declared and is not live; made again, it is live (zebra's add)."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del vxlan200")
    r1.cmd_raises("ip link del br200")
    expect(vni_has(r1, 200, inKernel="False", modelReason="none"), "bd200 live")
    expect(r1_vtep_at_r2(tgen, 200, False), "r1 stays a VTEP of 200 at r2")
    add_vni(r1, 200, "RED")
    expect(vni_has(r1, 200, inKernel="True"), "bd200 not live with its device")
    expect(r1_vtep_at_r2(tgen, 200, True), "r1 is no VTEP of 200 at r2 again")


def test_local_mac_at_r2(tgen):
    """`bgp local-mac` on the live VNI 100 for a MAC r1 learnt in br100 (a
    static entry on a port of its own): r2's RT-2 of the MAC carries
    sequence 5 (MAC mobility). Removed, the MAC-only RT-2 r1 learnt is at
    r2 again, without the sequence: zebra still holds the MAC."""
    r1 = tgen.gears["r1"]

    def mac_route(mm5):
        "A check: r2 has the MAC-only RT-2 of the MAC, with MM:5 or without."

        def check():
            routes = r1_routes_at_r2(tgen, "macip", LOCAL_MAC)
            mac_only = [
                path
                for paths in routes.values()
                for path in paths
                if path[0].endswith("[%s]" % LOCAL_MAC)
            ]
            if not mac_only:
                return "no MAC-only RT-2 of the MAC at r2: %s" % routes
            ecoms = [e for path in mac_only for e in path[1]]
            has = any("MM:5" in e.split() for e in ecoms)
            return None if has == mm5 else "RT-2 of the MAC at r2: %s" % routes

        return check

    r1.cmd_raises("ip link add dummy100 type dummy")
    r1.cmd_raises("ip link set dummy100 master br100")
    r1.cmd_raises("ip link set dummy100 up")
    r1.cmd_raises("bridge fdb add %s dev dummy100 master static" % LOCAL_MAC)
    expect(mac_route(False), "the learnt MAC is not at r2")
    out = r1.vtysh_cmd("bgp local-mac vni 100 mac %s seq 5" % LOCAL_MAC)
    assert "%" not in out, out
    expect(mac_route(True), "no sequence 5 at r2")
    out = r1.vtysh_cmd("no bgp local-mac vni 100 mac %s" % LOCAL_MAC)
    assert "%" not in out, out
    expect(mac_route(False), "the learnt MAC is not at r2 after the removal")
    r1.cmd_raises("ip link del dummy100")


def test_local_mac_override_of_another_mac_stays(tgen):
    """Two MACs r1 learnt in br100, A and B, each with its own `bgp local-mac`
    sequence (7 and 9). The removal of A's asks zebra for the VNI again:
    at r2 A is back without a sequence (zebra's), B keeps 9, in r1's VNI
    table and at r2, after the replay is done in r1's bgpd. A replay of the
    VNI asked through the test command (a development build only, skipped
    without it) leaves B's 9 as well."""
    r1 = tgen.gears["r1"]
    mac_a, mac_b = LOCAL_MAC, "00:00:5e:00:53:12"

    def mm(ecoms, seq):
        "Whether the extended communities carry MM:<seq>, or no MM when seq is None."
        tokens = [t for e in ecoms for t in e.split()]
        has = [t for t in tokens if t.startswith("MM:")]
        return has == [] if seq is None else "MM:%d" % seq in has

    def at_r2(mac, seq):
        "A check: r2's MAC-only RT-2 of mac from r1 carries sequence seq."

        def check():
            routes = r1_routes_at_r2(tgen, "macip", mac)
            mac_only = [
                path
                for paths in routes.values()
                for path in paths
                if path[0].endswith("[%s]" % mac)
            ]
            if not mac_only:
                return "no MAC-only RT-2 of %s at r2: %s" % (mac, routes)
            ecoms = [e for path in mac_only for e in path[1]]
            return None if mm(ecoms, seq) else "RT-2 of %s at r2: %s" % (mac, routes)

        return check

    def in_r1(mac, seq):
        "Whether r1's VNI 100 table has the MAC-only route of mac with seq."
        out = r1.vtysh_cmd(
            "show bgp l2vpn evpn route vni 100 mac %s json" % mac, isjson=True
        )
        ecoms = ecoms_of(out)
        return bool(ecoms) and mm(ecoms, seq)

    def replay_done(at):
        "A check: r1's bgpd took zebra's DONE of a test replay of VNI 100."

        def check():
            log = r1.run("cat %s/bgpd.log" % r1.gearlogdir)[at:]
            done = re.search(r"Rx EVPN_REPLAY_DONE vrf \d+ scope 1 VNI 100 id 0\b", log)
            return None if done else "no replay of VNI 100 done in bgpd.log"

        return check

    def log_end():
        return len(r1.run("cat %s/bgpd.log" % r1.gearlogdir))

    def override(mac, seq):
        out = r1.vtysh_cmd("bgp local-mac vni 100 mac %s seq %d" % (mac, seq))
        assert "%" not in out and "error" not in out, out

    r1.cmd_raises("ip link add dummy100 type dummy")
    r1.cmd_raises("ip link set dummy100 master br100")
    r1.cmd_raises("ip link set dummy100 up")
    for mac in (mac_a, mac_b):
        r1.cmd_raises("bridge fdb add %s dev dummy100 master static" % mac)
        expect(at_r2(mac, None), "the learnt MAC %s is not at r2" % mac)
    override(mac_a, 7)
    override(mac_b, 9)
    expect(at_r2(mac_a, 7), "no sequence 7 of A at r2")
    expect(at_r2(mac_b, 9), "no sequence 9 of B at r2")

    at = log_end()
    out = r1.vtysh_cmd("no bgp local-mac vni 100 mac %s" % mac_a)
    assert "%" not in out and "error" not in out, out
    expect(replay_done(at), "the removal's replay of VNI 100 not done")
    assert in_r1(mac_b, 9), "B lost its override in r1 at the replay"
    expect(at_r2(mac_a, None), "A is not back at r2 with zebra's sequence")
    expect(at_r2(mac_b, 9), "B lost its override at r2")

    try:
        at = log_end()
        out = evpn_zebra_replay_ask(r1, "vni 100")
        assert "%" not in out, out
        expect(replay_done(at), "the test replay of VNI 100 not done")
        assert in_r1(mac_b, 9), "B lost its override in r1 at the test replay"
        assert in_r1(mac_a, None), "A has a sequence in r1 after the test replay"
        expect(at_r2(mac_b, 9), "B lost its override at r2 after the test replay")
    finally:
        try:
            out = r1.vtysh_cmd("no bgp local-mac vni 100 mac %s" % mac_b)
            assert "%" not in out and "error" not in out, out
            expect(at_r2(mac_b, None), "B is not back at r2 with zebra's sequence")
        finally:
            r1.cmd("ip link del dummy100")


def test_local_mac_override_removed_while_not_live(tgen):
    """`bgp local-mac` with sequence 5 for a MAC r1 learnt in br200, then
    br200 leaves VRF RED (bd200 not live, wrong VRF): the removal of the
    override succeeds. Back in RED, r2's RT-2 of the MAC carries zebra's
    sequence, none."""
    r1 = tgen.gears["r1"]
    mac = "00:00:5e:00:53:23"

    def at_r2(seq):
        "A check: r2's MAC-only RT-2 of mac from r1 has MM:<seq>, or no MM."

        def check():
            routes = r1_routes_at_r2(tgen, "macip", mac)
            mac_only = [
                path
                for paths in routes.values()
                for path in paths
                if path[0].endswith("[%s]" % mac)
            ]
            if not mac_only:
                return "no MAC-only RT-2 of %s at r2: %s" % (mac, routes)
            ecoms = [e for path in mac_only for e in path[1]]
            mms = [t for e in ecoms for t in e.split() if t.startswith("MM:")]
            want = [] if seq is None else ["MM:%d" % seq]
            return None if mms == want else "RT-2 of %s at r2: %s" % (mac, routes)

        return check

    r1.cmd_raises("ip link add dummy200 type dummy")
    try:
        r1.cmd_raises("ip link set dummy200 master br200")
        r1.cmd_raises("ip link set dummy200 up")
        r1.cmd_raises("bridge fdb add %s dev dummy200 master static" % mac)
        expect(at_r2(None), "the learnt MAC is not at r2")
        out = r1.vtysh_cmd("bgp local-mac vni 200 mac %s seq 5" % mac)
        assert "%" not in out and "error" not in out, out
        expect(at_r2(5), "no sequence 5 at r2")

        r1.cmd_raises("ip link set br200 nomaster")
        expect(
            vni_has(r1, 200, inKernel="False", modelReason="wrong VRF"), "bd200 live"
        )
        out = r1.vtysh_cmd("no bgp local-mac vni 200 mac %s" % mac)
        assert "%" not in out and "error" not in out, out

        r1.cmd_raises("ip link set br200 master RED")
        expect(vni_has(r1, 200, inKernel="True", modelReason="none"), "bd200 back")
        expect(at_r2(None), "the MAC is not back at r2 with zebra's sequence")
    finally:
        r1.cmd("ip link set br200 master RED")
        r1.cmd("ip link del dummy200")


def test_classic_bgpd_ignores_a_declared_rd(tgen):
    """r2 runs a classic bgpd: a bridge domain's rd in its tree is taken by
    mgmtd and not applied by mode; r2's zebra says so: the log line
    and servicesEvpnIgnored name the RD."""
    r2 = tgen.gears["r2"]
    at = len(r2.run("cat %s/zebra.log" % r2.gearlogdir))
    tree = services((100,))
    tree[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["rd"] = {
        "as2": {"administrator": 65000, "assigned-number": 77}
    }
    # a domain setting only bgpd applies needs the AS of l3vpn default: its
    # BGP with its AS in mgmtd's tree, which a classic bgpd ignores
    edits_ok(
        r2,
        [
            ("merge", BGP, {"frr-bgp:bgp": {"autonomous-system": 65000}}),
            ("merge", ROOT, tree),
        ],
    )

    def ignored():
        out = r2.vtysh_cmd("show evpn json", isjson=True)
        path = out.get("servicesEvpnIgnored", "")
        if not path.endswith("/evpn/rd/as2/administrator"):
            return "servicesEvpnIgnored %r" % path
        log = r2.run("cat %s/zebra.log" % r2.gearlogdir)[at:]
        if "frr-services: EVPN mode classic, %s" % path not in log:
            return "no log line of %s" % path
        return None

    expect(ignored, "the classic zebra does not say the RD is ignored")
    edit_ok(r2, "remove", ROOT)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
