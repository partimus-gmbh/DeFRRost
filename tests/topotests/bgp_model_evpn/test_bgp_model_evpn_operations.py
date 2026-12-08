#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The bridge domains of a model bgpd (r1: zebra, mgmtd, bgpd --model) in
operation, seen at the classic VTEP r2 where they show there:

- the auto route target with a four-byte AS (4200000001 on both): r2
  derives the same value and imports r1's routes, as-vni and rfc8365;
- duplicate address detection on, off and unset with a MAC that moves
  between h1 (behind r1) and h2 (behind r2), at r1's zebra;
- the multihoming knobs of the domain that show at r2 with r1's segment
  on hostbond1 (h3): EAD per EVI sent or not, the EAD per ES route
  targets. The segment is configured after the test of the detection:
  with a local segment zebra does no duplicate address detection;
- the domain's VXLAN admin-state disable, enable and unset;
- a bridge domain declared while r1's zebra is stopped, then zebra
  started;
- the whole tree written and every daemon of r1 started cold, then zebra
  alone, bgpd alone and mgmtd restarted: r2 sees what it saw live, the
  RT-2 of a silent host included;
- the domain of the neighbor's EVPN family named and unset (r2's session
  and routes unchanged), and a domain that does not exist refused.

r1 has the tenant RED with br100, br200 and br300 in VRF RED (VNIs 100,
200, 300). h1 sits on r1-eth1 in br100, h3 on hostbond1 (an Ethernet
segment) in br200, h2 on r2-eth1 in r2's br100. A host that never sends
sits behind r1-eth1 too: a static entry of r1's br100.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config, config_loads_ok, edit_ok, edit_refused, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

AS = 4200000001
# the global administrator of an auto route target: the low 16 bits of the AS
AS_LOW = AS & 0xFFFF
ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
DOMAIN = ROOT + "/domain[name='dc']"
L3VPN = ROOT + "/l3vpn[name='RED']"
# the top of frr-bgp: the views and all-instances
TOP = "/frr-bgp:bgp"
NEIGHBOR = BGP + "/neighbor[address='192.168.1.2']"
# the MAC that h1 and h2 both use for the detection of a duplicate
MOVING_MAC = "00:00:5e:00:53:31"
# a host behind r1 that never sends: a static entry of br100, it never ages out
SILENT_MAC = "00:00:5e:00:53:41"
EAD_ES_TAG = "[1]:[4294967295]:"
EAD_EVI_TAG = "[1]:[0]:"

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": AS,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": AS}],
    }
}


def bd_entry(vni):
    return L3VPN + "/vpls[name='bd%d']/domain[name='dc']" % vni


def services(vnis):
    "The domain dc and the tenant RED with a bridge domain per VNI."
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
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


def bd_data(vni, evpn):
    "The tree of bd<vni>'s entry of the domain with evpn."
    vpls = {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": evpn}]}
    return {MODULE: {"l3vpn": [{"name": "RED", "vpls": [vpls]}]}}


def domain_data(**fields):
    "The tree of the domain dc with fields."
    domain = {"name": "dc", "transport": {"vxlan": {}}}
    domain.update(fields)
    return {MODULE: {"domain": [domain]}}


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


def build_topo(tgen):
    "r1 and r2 on s1; h1 behind r1-eth1, h2 behind r2-eth1, h3 behind r1-eth2."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "10.10.100.11/24", "via 10.10.100.1")
    tgen.add_host("h2", "10.10.100.12/24", "via 10.10.100.1")
    tgen.add_host("h3", "10.10.200.13/24", "via 10.10.200.1")
    for host, router in (("h1", "r1"), ("h2", "r2"), ("h3", "r1")):
        switch = tgen.add_switch("s-%s" % host)
        switch.add_link(tgen.gears[router])
        switch.add_link(tgen.gears[host])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    for vni in (100, 200, 300):
        add_vni(r1, vni, "RED")
        add_vni(r2, vni)
    r1.cmd_raises("ip link set r1-eth1 master br100")
    r1.cmd_raises("bridge fdb add %s dev r1-eth1 master static" % SILENT_MAC)
    r2.cmd_raises("ip link set r2-eth1 master br100")
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth2 down")
    r1.cmd_raises("ip link set r1-eth2 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br200")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth2 up")
    r1.load_frr_config(
        os.path.join(CWD, "operations/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    r2.load_frr_config(os.path.join(CWD, "operations/r2/frr.conf"))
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


def show_json(router, command):
    """The JSON object of a show: a show that fails or answers no JSON
    object fails the test, it is never read as an empty answer."""
    out = router.vtysh_cmd(command)
    try:
        data = json.loads(out)
    except ValueError as error:
        raise AssertionError(
            "%s: %s: no JSON (%s):\n%s" % (router.name, command, error, out)
        )
    assert isinstance(data, dict), "%s: %s: no JSON object: %s" % (
        router.name,
        command,
        out,
    )
    return data


def r1_routes_at_r2(tgen, kind):
    """r1's routes of type kind (multicast, macip, ead) in r2's EVPN
    table: {rd: [(prefix, extended communities)]}, the paths with r1's
    VTEP address as next hop, the communities of those paths only. Not by
    the prefix: an EAD route's prefix carries no VTEP address (r2 shows
    0.0.0.0 there)."""
    command = "show bgp l2vpn evpn route type %s json" % kind
    out = show_json(tgen.gears["r2"], command)
    assert "numPrefix" in out, "r2: %s: no route count: %s" % (command, out)
    found = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if not prefix.startswith("["):
                continue
            mine = [p for p in paths_of(routes) if LO["r1"] in nexthops_of(p)]
            if not mine:
                continue
            ecoms = sorted(e for p in mine for e in ecoms_of(p))
            found.setdefault(rd, []).append((prefix, ecoms))
    return found


def paths_of(routes):
    "The paths of a prefix of the EVPN table: each path once, whatever list holds it."
    paths = []
    for item in routes.get("paths", []) if isinstance(routes, dict) else []:
        if isinstance(item, list):
            paths += [p for p in item if isinstance(p, dict)]
        elif isinstance(item, dict):
            paths.append(item)
    return paths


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
    "A check: r2's zebra has r1 as a remote VTEP of vni (an RT-3 of r1 imported), or not."

    def check():
        out = show_json(tgen.gears["r2"], "show evpn vni %d json" % vni)
        # zebra writes the count for every VNI it has, the list only when
        # it is not empty: an answer without the count shows no absence
        if out.get("vni") != vni or not isinstance(out.get("numRemoteVteps"), int):
            return "r2 does not show VNI %d: %s" % (vni, out)
        vteps = [v.get("ip") for v in out.get("remoteVteps", [])]
        if (LO["r1"] in vteps) == present:
            return None
        return "VNI %d at r2: remote VTEPs %s" % (vni, vteps)

    return check


def bgp_vni(router, vni):
    """router's bgpd on the VNI (show bgp l2vpn evpn vni N json), {} if it
    has none. A failed show fails the test."""
    return show_json(router, "show bgp l2vpn evpn vni %d json" % vni)


def vni_has(r1, vni, **fields):
    "A check: r1's bgpd shows vni with fields."

    def check():
        return topotest.json_cmp(bgp_vni(r1, vni), fields)

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backends(r1, names, present=True):
    "A check: the daemons names are backends of mgmtd (present), or none of them is."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        missing = [n for n in names if (n in out) != present]
        return None if not missing else "backends %s: %s" % (missing, out)

    return check


def r1_view(tgen):
    """What r2 holds of r1 (its RT-3 routes by RD with their extended
    communities, the RT-2 of the silent host) and r1's bgpd on each
    declared VNI (RD, route targets, live): the state a cold start and a
    restart must give again. Of the RT-2 routes the silent host's: the
    MACs the bridges learnt age out on their own, a static entry does not,
    and zebra sends it only in a replay."""
    r1 = tgen.gears["r1"]
    vnis = {}
    for vni in (100, 200, 300):
        out = bgp_vni(r1, vni)
        if "vni" in out:
            vnis[vni] = (
                out.get("rd"),
                sorted(out.get("importRts", [])),
                sorted(out.get("exportRts", [])),
                out.get("inKernel"),
            )
    macip = {
        rd: [r for r in routes if SILENT_MAC in r[0]]
        for rd, routes in r1_routes_at_r2(tgen, "macip").items()
    }
    return {
        "multicast": r1_routes_at_r2(tgen, "multicast"),
        "macip": {rd: routes for rd, routes in macip.items() if routes},
        "vnis": vnis,
    }


def view_is(tgen, want):
    "A check: r1_view() is want."

    def check():
        got = r1_view(tgen)
        return None if got == want else "r1 now %s, before %s" % (got, want)

    return check


#
# the tests
#


def test_base_and_bridge_domains(tgen):
    "The BGP of l3vpn default with a four-byte AS, the domain and bd100, bd200."
    r1 = tgen.gears["r1"]
    expect(backends(r1, ["bgpd", "zebra"]), "bgpd or zebra is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    expect(lambda: check_session(tgen), "no session")
    edit_ok(r1, "merge", ROOT, services((100, 200)))
    expect(rt3_rds(tgen, ["10.0.0.1:100", "10.0.0.1:200"]), "RT-3 of 100 and 200")


def test_four_byte_as_auto_route_target(tgen):
    """The auto export route target of VNI 100 with the AS 4200000001: the
    value r2 derives with the same AS (as-vni, then rfc8365 at the domain
    and at r2), on r1's RT-3 at r2, and r2 imports it (r1 is a remote VTEP
    of 100 at r2). Unset at both: as-vni again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    evpn = "configure terminal\nrouter bgp %d\naddress-family l2vpn evpn\n" % AS

    def same_as_r2(value):
        def check():
            mine = sorted(bgp_vni(r1, 100).get("exportRts", []))
            theirs = sorted(bgp_vni(r2, 100).get("exportRts", []))
            if mine != [value] or theirs != [value]:
                return "export RTs of 100: r1 %s, r2 %s, not %s" % (mine, theirs, value)
            ecoms = [
                e
                for p in r1_routes_at_r2(tgen, "multicast").get("10.0.0.1:100", [])
                for e in p[1]
            ]
            if not any("RT:%s" % value in e.split() for e in ecoms):
                return "RT-3 of 100 at r2 without RT:%s: %s" % (value, ecoms)
            return None

        return check

    as_vni = "%d:100" % AS_LOW
    rfc8365 = "%d:%d" % (AS_LOW, 0x10000000 + 100)
    expect(same_as_r2(as_vni), "as-vni with a four-byte AS")
    expect(r1_vtep_at_r2(tgen, 100, True), "r2 does not import r1's RT-3 of 100")
    config(r2, evpn + "auto-route-target both rfc8365-compatible\n")
    edit_ok(
        r1,
        "merge",
        ROOT,
        domain_data(evpn={"auto-route-target-format": "rfc8365"}),
    )
    expect(same_as_r2(rfc8365), "rfc8365 with a four-byte AS")
    expect(r1_vtep_at_r2(tgen, 100, True), "r2 does not import r1's rfc8365 RT-3")
    edit_ok(r1, "remove", DOMAIN + "/evpn/auto-route-target-format")
    config(r2, evpn + "no auto-route-target both rfc8365-compatible\n")
    expect(same_as_r2(as_vni), "as-vni again")


def mac_at_r1(r1):
    "r1's zebra on MOVING_MAC in VNI 100: its type (local, remote), None if none."
    out = r1.vtysh_cmd("show evpn mac vni 100 json", isjson=True)
    macs = out.get("macs", out)
    entry = macs.get(MOVING_MAC) if isinstance(macs, dict) else None
    return entry.get("type") if isinstance(entry, dict) else None


def duplicate_at_r1(r1):
    """Whether r1's zebra holds MOVING_MAC as a duplicate in VNI 100, None
    where zebra did not answer (an absent duplicate is a reply too)."""
    out = r1.vtysh_json("show evpn mac vni 100 duplicate json")
    if out is None:
        return None
    return MOVING_MAC in out.get("macs", {})


# where the hosts send MOVING_MAC's frames: an address nobody has, with a
# permanent neighbor entry on each host for a MAC nobody has, so each send
# is one frame (no ARP request, no retry of it, no reply)
SINK_IP = "10.10.100.250"
SINK_MAC = "00:00:5e:00:53:3f"


class Mover:
    """MOVING_MAC sent from h1 or from h2, one frame per move: each move is
    one mobility event for r1's zebra and r2's."""

    def __init__(self, tgen):
        self.tgen = tgen
        for host in ("h1", "h2"):
            gear = tgen.gears[host]
            gear.cmd_raises("ip link set %s-eth0 address %s" % (host, MOVING_MAC))
            # no router or neighbor discovery of its own that moves the MAC
            gear.cmd_raises("sysctl -w net.ipv6.conf.%s-eth0.disable_ipv6=1" % host)
            gear.cmd_raises(
                "ip neigh replace %s lladdr %s dev %s-eth0 nud permanent"
                % (SINK_IP, SINK_MAC, host)
            )

    def send(self, host):
        self.tgen.gears[host].run("ping -c 1 -W 1 %s" % SINK_IP)

    def move(self, host, stop_at_duplicate):
        """The MAC sent from host: r1 has it local (h1) or remote (h2), or,
        with stop_at_duplicate, holds it as a duplicate."""
        r1 = self.tgen.gears["r1"]
        want = "local" if host == "h1" else "remote"
        self.send(host)

        def check():
            if stop_at_duplicate and duplicate_at_r1(r1) is True:
                return None
            got = mac_at_r1(r1)
            return None if got == want else "the MAC at r1 is %s, not %s" % (got, want)

        expect(check, "the MAC did not move to %s" % host, count=30)

    def moves(self, count):
        "count moves from h1 to h2 and back, from h1's side."
        for i in range(count):
            self.move("h2" if i % 2 == 0 else "h1", False)

    def next_host(self, done):
        "The host of the move after done moves (moves())."
        return "h2" if done % 2 == 0 else "h1"


def test_duplicate_address_detection(tgen):
    """The domain's duplicate address detection with a MAC that moves
    between h1 (r1) and h2 (r2), one frame per move. zebra counts the moves
    of a detection window (zebra_evpn_dup_addr_detect_for_mac(), RFC 7432
    section 15.1): the move to r1 that starts the window is the first, each
    move after it within detection-time one more, and the move that brings
    the count to max-moves marks the MAC duplicate. Each window here starts
    with the MAC moved to h2 and back to h1 (the move back is the first).

    - On with max-moves 3: no duplicate after the first move of the window
      and one more, a duplicate at the move after it (the third),
    - off: none after six moves,
    - unset (enable, 5 moves in 180 s): no duplicate at the fourth move of
      the window, a duplicate at the fifth."""
    r1 = tgen.gears["r1"]
    dad = DOMAIN + "/evpn/duplicate-address-detection"
    mover = Mover(tgen)

    def start():
        """A window that starts now: r1 forgets the duplicate (its count
        goes back to 0), the MAC moves to h2 (no count without a window)
        and back to h1, the first move of the window."""
        r1.vtysh_cmd("clear evpn dup-addr vni 100")
        expect(
            lambda: None if duplicate_at_r1(r1) is False else "still a duplicate",
            "the duplicate is not cleared",
        )
        mover.move("h2", False)
        mover.move("h1", False)

    def threshold(max_moves, what):
        """From the start of a window: no duplicate after max_moves - 1
        moves, a duplicate at the move max_moves."""
        start()
        mover.moves(max_moves - 2)
        got = duplicate_at_r1(r1)
        assert got is False, "%s: duplicate after %d moves of the window: %s" % (
            what,
            max_moves - 1,
            got,
        )
        mover.move(mover.next_host(max_moves - 2), True)
        expect(
            lambda: None if duplicate_at_r1(r1) is True else "no duplicate",
            "%s: no duplicate at move %d of the window" % (what, max_moves),
        )

    edit_ok(
        r1,
        "merge",
        ROOT,
        domain_data(
            evpn={"duplicate-address-detection": {"detect": "enable", "max-moves": 3}}
        ),
    )
    threshold(3, "detection on with max-moves 3")

    edits_ok(
        r1,
        [
            ("remove", dad, None),
            (
                "merge",
                ROOT,
                domain_data(
                    evpn={"duplicate-address-detection": {"detect": "disable"}}
                ),
            ),
        ],
    )
    start()
    mover.moves(6)
    got = duplicate_at_r1(r1)
    assert got is False, "detection off: a duplicate: %s" % got

    edit_ok(r1, "remove", dad)
    threshold(5, "detection unset")

    # h2 gives the MAC up: r1 has it local again
    tgen.gears["h2"].cmd_raises("ip link set h2-eth0 address 00:00:5e:00:53:32")
    r1.vtysh_cmd("clear evpn dup-addr vni 100")
    expect(
        lambda: None if duplicate_at_r1(r1) is False else "still a duplicate",
        "the duplicate is not cleared",
    )
    mover.move("h1", False)


def ead_at_r2(tgen, tag):
    "r1's EAD routes at r2 whose prefix starts with tag: [(prefix, ecoms)]."
    return [
        route
        for routes in r1_routes_at_r2(tgen, "ead").values()
        for route in routes
        if route[0].startswith(tag)
    ]


def test_multihoming_ead_per_evi_send(tgen):
    """r1's segment on hostbond1 (bd200), configured here: r2 has its EAD
    per ES and per EVI routes. ead-evi-send disable: the EAD per EVI route
    goes; enable: it comes back; unset: it stays."""
    r1 = tgen.gears["r1"]
    # zebra turns duplicate address detection off for good with its first
    # local segment (zebra_evpn_mh_dup_addr_detect_off()): the segment
    # comes after the test of the detection
    config(
        r1,
        "configure terminal\ninterface hostbond1\n"
        " evpn mh es-id 1\n evpn mh es-sys-mac 44:38:39:ff:ff:01\n",
    )

    def evi(present):
        def check():
            has = bool(ead_at_r2(tgen, EAD_EVI_TAG))
            return None if has == present else "EAD-EVI of r1 at r2: %s" % has

        return check

    expect(lambda: None if ead_at_r2(tgen, EAD_ES_TAG) else "none", "no EAD-ES at r2")
    expect(evi(True), "no EAD-EVI at r2")
    edit_ok(
        r1,
        "merge",
        ROOT,
        domain_data(evpn={"multihoming": {"ead-evi-send": "disable"}}),
    )
    expect(evi(False), "ead-evi-send disable")
    edit_ok(
        r1,
        "merge",
        ROOT,
        domain_data(evpn={"multihoming": {"ead-evi-send": "enable"}}),
    )
    expect(evi(True), "ead-evi-send enable")
    edit_ok(r1, "remove", DOMAIN + "/evpn/multihoming")
    expect(evi(True), "ead-evi-send unset")


def test_multihoming_ead_es_route_target(tgen):
    "ead-es-route-target written: r1's EAD per ES route carries it at r2; removed: not."
    r1 = tgen.gears["r1"]

    def carries(present):
        def check():
            ecoms = [e for _, es in ead_at_r2(tgen, EAD_ES_TAG) for e in es]
            has = any("RT:65000:4444" in e.split() for e in ecoms)
            return None if has == present else "EAD-ES of r1 at r2: %s" % ecoms

        return check

    edit_ok(
        r1,
        "merge",
        ROOT,
        domain_data(
            evpn={
                "multihoming": {
                    "ead-es-route-target": {
                        "as2": [{"global-admin": 65000, "local-admin": 4444}]
                    }
                }
            }
        ),
    )
    expect(carries(True), "the EAD-ES route target at r2")
    edit_ok(r1, "remove", DOMAIN + "/evpn/multihoming")
    expect(carries(False), "the EAD-ES route target stays at r2")


def bgp_without_vni(router, vni):
    """A check: router's bgpd has its EVPN instance and no VNI vni in it,
    from the show of all VNIs. The show of one VNI answers {} for an absent
    VNI and for an absent EVPN instance alike."""

    def check():
        out = show_json(router, "show bgp l2vpn evpn vni json")
        if "numL2Vnis" not in out:
            return "bgpd shows no EVPN instance: %s" % out
        return None if str(vni) not in out else "bgpd holds VNI %d: %s" % (vni, out)

    return check


def test_vxlan_admin_state(tgen):
    """The domain's transport vxlan admin-state disable: zebra admits no VNI, bgpd's
    EVPN is off (it reads the admin state from the tree), r2 loses r1's
    RT-3 and r1's bgpd holds no VNI; enable: back; unset (the schema's
    enable): stays."""
    r1 = tgen.gears["r1"]
    state = DOMAIN + "/transport/vxlan/admin-state"
    both = ["10.0.0.1:100", "10.0.0.1:200"]
    edit_ok(
        r1, "merge", ROOT, domain_data(transport={"vxlan": {"admin-state": "disable"}})
    )
    expect(rt3_rds(tgen, []), "admin-state disable")
    expect(bgp_without_vni(r1, 100), "bgpd holds VNI 100 with admin-state disable")
    edit_ok(
        r1, "merge", ROOT, domain_data(transport={"vxlan": {"admin-state": "enable"}})
    )
    expect(rt3_rds(tgen, both), "admin-state enable")
    expect(
        vni_has(r1, 100, inKernel="True"), "VNI 100 not live with admin-state enable"
    )
    edit_ok(r1, "remove", state)
    expect(rt3_rds(tgen, both), "admin-state unset")


def test_bridge_domain_declared_while_zebra_is_stopped(tgen):
    """zebra stopped, bd300 declared (bgpd takes it, nothing comes from
    zebra), zebra started: it takes mgmtd's tree, bgpd's full replay at
    connect makes bd300 live, r2 has its RT-3."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    expect(backends(r1, ["zebra"], present=False), "zebra did not stop")
    edit_ok(r1, "merge", ROOT, services((100, 200, 300)))
    expect(vni_has(r1, 300, inKernel="False"), "bd300 live without zebra")
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "starting zebra: %s" % error
    expect(backends(r1, ["zebra"]), "zebra did not come back")
    expect(
        rt3_rds(tgen, ["10.0.0.1:100", "10.0.0.1:200", "10.0.0.1:300"]),
        "RT-3 of 300 after zebra started",
    )
    expect(vni_has(r1, 300, inKernel="True"), "bd300 not live")
    expect(lambda: check_session(tgen), "no session after zebra started")


# the tree of the cold start: settings of the domain and of each bridge domain
FULL_TREE = {
    MODULE: {
        "domain": [
            {
                "name": "dc",
                "transport": {"vxlan": {}},
                "evpn": {
                    "mac-vrf-site-of-origin": {
                        "as2": {"global-admin": 65000, "local-admin": 55}
                    },
                },
            }
        ],
        "l3vpn": [
            {
                "name": "RED",
                "vpls": [
                    {
                        "name": "bd100",
                        "domain": [
                            {
                                "name": "dc",
                                "evpn": {
                                    "vni": 100,
                                    "rd": {
                                        "as2": {
                                            "administrator": 65000,
                                            "assigned-number": 7,
                                        }
                                    },
                                    "route-target": {
                                        "export": {
                                            "as2": [
                                                {
                                                    "global-admin": 65000,
                                                    "local-admin": 1111,
                                                }
                                            ],
                                            "auto-route-target": "always",
                                        }
                                    },
                                },
                            }
                        ],
                    },
                    {
                        "name": "bd200",
                        "domain": [
                            {
                                "name": "dc",
                                "evpn": {"vni": 200, "rd": {"auto-index": 9}},
                            }
                        ],
                    },
                    {
                        "name": "bd300",
                        "domain": [
                            {"name": "dc", "evpn": {"vni": 300, "flooding": "disable"}}
                        ],
                    },
                ],
            }
        ],
    }
}

LIVE = {}


def daemons_of(router):
    "The daemons the router runs."
    return [name for name, on in router.net.daemons.items() if on]


def restarted(tgen, names, replay_config):
    "Stop names of r1, start them again (mgmtd first), then r2 sees r1 as live."
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(names)
    error = r1.net.startRouterDaemons(names, replay_config=replay_config)
    assert error == "", "starting %s: %s" % (names, error)
    if replay_config:
        config_loads_ok(r1)
    expect(backends(r1, ["bgpd", "zebra"]), "bgpd or zebra is no backend again")
    expect(lambda: check_session(tgen), "no session after the restart of %s" % names)
    expect(view_is(tgen, LIVE["view"]), "r1 after the restart of %s" % names, count=90)


def test_cold_start_against_live_edit(tgen):
    """The whole tree by a live edit (SoO, a configured RD with a manual and
    the auto export RT, rd auto-index, flooding disable), written; every
    daemon of r1 stopped and started with the written configuration: r2
    sees r1's routes and r1's bgpd holds its VNIs as they were live."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "replace", ROOT, with_base(FULL_TREE, BASE))
    expect(rt3_rds(tgen, ["65000:7", "10.0.0.1:9"]), "the live tree at r2")
    expect(r1_vtep_at_r2(tgen, 300, False), "bd300 floods by RT-3")
    expect(
        lambda: None
        if list(r1_view(tgen)["macip"]) == ["65000:7"]
        else r1_view(tgen)["macip"],
        "the silent host is not at r2 under bd100's RD",
    )
    LIVE["view"] = r1_view(tgen)
    assert "[OK]" in r1.vtysh_cmd("write memory")
    restarted(tgen, daemons_of(r1), True)


def test_zebra_restarted_alone(tgen):
    "zebra alone stopped and started: it takes mgmtd's tree, r2 sees r1 as before."
    restarted(tgen, ["zebra"], False)


def test_bgpd_restarted_alone(tgen):
    "bgpd alone stopped and started: it takes mgmtd's tree, r2 sees r1 as before."
    restarted(tgen, ["bgpd"], False)


def test_mgmtd_restarted(tgen):
    """mgmtd stopped: bgpd ends with it (a model bgpd lives for one
    connection to mgmtd). mgmtd started with the written configuration,
    then bgpd: r2 sees r1 as before."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["mgmtd"])

    def bgpd_ended():
        running = [name for name, _ in r1.net.listDaemons()]
        return None if "bgpd" not in running else "bgpd still runs: %s" % running

    expect(bgpd_ended, "bgpd did not end with mgmtd")
    error = r1.net.startRouterDaemons(["mgmtd"], replay_config=True)
    assert error == "", "starting mgmtd: %s" % error
    config_loads_ok(r1)
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", "starting bgpd: %s" % error
    expect(backends(r1, ["bgpd", "zebra"]), "bgpd or zebra is no backend again")
    expect(lambda: check_session(tgen), "no session after mgmtd restarted")
    expect(view_is(tgen, LIVE["view"]), "r1 after mgmtd restarted", count=90)


def established_count(tgen):
    "How often r2's session to r1 was established."
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    return out.get("192.168.1.1", {}).get("connectionsEstablished")


def test_neighbor_evpn_domain(tgen):
    """The neighbor's service domain named (the only domain), in a
    peer-group without members, and unset: r2's session is not reset and
    r2 sees r1's routes as before (bgpd's state text has no line for the
    leaf, nothing else to see). A domain that does not exist is refused by
    its leafref, and a neighbor of a view that names one by bgpd's rule:
    nothing changes."""
    r1 = tgen.gears["r1"]
    leaf = NEIGHBOR + "/domain[.='dc']"
    expect(lambda: check_session(tgen), "no session")
    expect(view_is(tgen, LIVE["view"]), "r1 before the domain leaf")
    count = established_count(tgen)
    assert count, "r2 has no count of established sessions"

    def unchanged():
        assert established_count(tgen) == count, "r2's session was reset"
        assert check_session(tgen) is None, check_session(tgen)
        assert r1_view(tgen) == LIVE["view"], "r1's routes at r2 changed"

    def neighbor(*domains):
        entry = {"address": "192.168.1.2", "domain": list(domains)}
        return {"frr-bgp:bgp": {"neighbor": [entry]}}

    # refused while the neighbor names none: the list takes one entry
    edit_refused(
        r1, "merge", BGP, neighbor("no-such-domain"), "no-such-domain", BGP, unchanged
    )
    edit_ok(r1, "merge", BGP, neighbor("dc"))
    expect(view_is(tgen, LIVE["view"]), "r1 with the domain named")
    unchanged()
    group = {"name": "EVPN", "remote-as": "internal", "domain": ["dc"]}
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"peer-group": [group]}})
    unchanged()
    view = {
        "name": "v1",
        "autonomous-system": 65010,
        "neighbor": [{"address": "192.168.9.2", "remote-as": 65011, "domain": ["dc"]}],
    }
    edit_refused(
        r1,
        "merge",
        TOP,
        {"frr-bgp:bgp": {"view": [view]}},
        "only l3vpn default exchanges the EVPN routes of a service domain",
        TOP,
        unchanged,
    )
    edit_ok(r1, "remove", BGP + "/peer-group[name='EVPN']")
    edit_ok(r1, "remove", leaf)
    expect(view_is(tgen, LIVE["view"]), "r1 with the domain unset")
    unchanged()


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
