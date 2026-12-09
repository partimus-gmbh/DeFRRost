#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
EVPN objects of a classic bgpd (r1) made while no RD index is free, seen
at the peer r2: they send nothing under the zero RD or another holder's
RD, and each originates under an RD of its own once an index is free.

The index space is filled with a test-only holder: "test bgp rd-index
hold-free" holds every index an allocation would give, "test bgp rd-index
release all" gives them back (bgpd/bgp_rd_index.c). They exist in a
development build only: without them the module is skipped. The base
instance holds its index from before the fill.

While the space is full r1 gets:
- the Ethernet segment es-id 1 on hostbond1 (in VLAN 100 of br0): its
  fragment has no index;
- VNI 100 (vx100, VLAN 100 of br0): a classic L2VNI without an index,
  with the static MAC HOST_MAC on the port d100: a local MAC route;
- VNI 200 (vx200, VLAN 200 of br0) with the configured RD 65000:200,
  which uses no index, later removed: it has no index either;
- the tenant RED (VRF RED, L3VNI 4000 on br4000) with a connected prefix
  in RED advertised as an IP prefix route: the tenant instance has no
  index.

r2 is a classic VTEP without VNIs: it only receives. Its routes are told
apart by type and route target: the RT-3 of a VNI carries the auto route
target 65000:VNI.

r1 shows each object without an RD as such, with the reason.

The tests run in order and each starts from the state the one before left.
"""

import json
import os

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: a classic bgpd's RD index allocation"
    ),
]

LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
ESI = "03:44:38:39:ff:ff:01:00:00:01"
EXPLICIT_RD = "65000:200"
NO_INDEX = "no free RD index"
RMAC = "52:54:00:00:01:a0"
HOST_MAC = "00:00:5e:00:53:41"


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1 (hostbond1)."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "10.10.100.11/24", "via 10.10.100.1")
    switch = tgen.add_switch("s-h1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


def skip_without_test_commands(tgen):
    """Skip the module where r1's bgpd has no RD index test commands: they
    exist in a development build only. Giving back all of the test holder,
    which holds nothing yet, changes nothing."""
    out = tgen.gears["r1"].vtysh_cmd("test bgp rd-index release all")
    if "Unknown command" in out:
        tgen.stop_topology()
        pytest.skip("bgpd has no RD index test commands (no development build)")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, "%s/frr.conf" % name))
    tgen.start_router()
    skip_without_test_commands(tgen)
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


def ecoms_of(node):
    "The extended community strings anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "extendedCommunity" and isinstance(value, dict):
                got += value.get("string", "").split()
            else:
                got += ecoms_of(value)
    elif isinstance(node, list):
        for value in node:
            got += ecoms_of(value)
    return got


def kind_of(prefix, ecoms):
    """What r1 sends a route for: rt3-VNI, rt2-VNI and ead-evi-VNI (the
    RT-3, a MAC route and the EAD per EVI route of a VNI, by its route
    target), es (type 4 of the segment), ead-es (type 1 of the segment, tag
    4294967295), rt5 (the prefix of RED), else other."""
    vnis = ",".join(sorted(c.split(":")[2] for c in ecoms if c.startswith("RT:65000:")))
    if prefix.startswith("[3]:"):
        return "rt3-%s" % vnis
    if prefix.startswith("[2]:"):
        return "rt2-%s" % vnis
    if prefix.startswith("[1]:[0]:") and ESI in prefix:
        return "ead-evi-%s" % vnis
    if prefix.startswith("[4]:") and ESI in prefix:
        return "es"
    if prefix.startswith("[1]:[4294967295]:") and ESI in prefix:
        return "ead-es"
    if prefix.startswith("[5]:") and "10.99.0.0" in prefix:
        return "rt5"
    return "other %s" % prefix


def kinds_at(router):
    """router's EVPN table by kind: {kind: set of RDs}. r2 originates
    nothing, so every route at r2 is r1's. None where bgpd did not answer
    (its answer counts its prefixes, numPrefix)."""
    out = router.vtysh_json("show bgp l2vpn evpn route json")
    if out is None or "numPrefix" not in out:
        return None
    kinds = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, paths in entry.items():
            if prefix.startswith("["):
                kinds.setdefault(kind_of(prefix, ecoms_of(paths)), set()).add(rd)
    return kinds


def kinds_agree(tgen, want=None):
    """A check: r1 originates the kinds want ({kind: set of RDs}; any, when
    None) and r2 holds exactly what r1 originates. r1's own table shows at
    once what it originates, r2's what reached it."""

    def check():
        at_r1 = kinds_at(tgen.gears["r1"])
        at_r2 = kinds_at(tgen.gears["r2"])
        if at_r1 is None or at_r2 is None:
            return "no answer: r1 %s, r2 %s" % (at_r1, at_r2)
        if want is not None and at_r1 != want:
            return "r1 originates %s, not %s" % (at_r1, want)
        if at_r2 != at_r1:
            return "r2 holds %s, r1 originates %s" % (at_r2, at_r1)
        return None

    return check


def r1_rd(rd):
    "rd is one of r1's auto RDs, router-id:index with an index."
    admin, _, index = rd.partition(":")
    return admin == LO["r1"] and index.isdigit() and int(index) != 0


def show_list(router, command):
    "The JSON list a show prints, None where it printed none."
    try:
        out = json.loads(router.vtysh_cmd(command))
    except ValueError:
        return None
    return out if isinstance(out, list) else None


def r1_shows(r1):
    """r1 knows the objects made while the space is full: VNIs 100 and 200
    live, the segment, the L3VNI of RED. None if so, else what is missing."""
    missing = []
    for vni in (100, 200):
        out = r1.vtysh_json("show bgp l2vpn evpn vni %d json" % vni)
        if out is None or out.get("inKernel") != "True":
            missing.append("VNI %d live: %s" % (vni, out))
    segments = show_list(r1, "show bgp l2vpn evpn es json")
    if not any(es.get("esi") == ESI for es in segments or []):
        missing.append("the segment: %s" % segments)
    out = r1.vtysh_json("show bgp vrf RED json")
    if out is None or out.get("vrfName") != "RED":
        missing.append("the tenant instance: %s" % out)
    out = r1.vtysh_json("show evpn vni 4000 json")
    if out is None or out.get("vni") != 4000 or out.get("state") != "Up":
        missing.append("the L3VNI 4000 in zebra: %s" % out)
    return "; ".join(missing) or None


def text_rd(text):
    'An RD of a text show as rds_shown() has it: RD, or ("none", reason).'
    if text.startswith("none, "):
        return ("none", text[len("none, ") :])
    return text


def text_line(r1, command, label):
    "What follows label on its line of command's text at r1, None where none."
    for line in r1.vtysh_cmd(command).splitlines():
        if line.strip().startswith(label):
            return line.strip()[len(label) :].strip()
    return None


def rds_shown(r1):
    """What r1 shows as the RD of each object: {object: RD, or ("none",
    reason)}, the objects vni100, vni200, red (the L3VNI 4000) and es, and
    in the text form of `show bgp vrf RED vni` (red text), the fragment RD
    of the segment's ES-EVI of VNI 100 in both forms of the ES-EVI detail
    (es-evi, es-evi text). None where a show did not answer."""
    shown = {}
    for name, command in (
        ("vni100", "show bgp l2vpn evpn vni 100 json"),
        ("vni200", "show bgp l2vpn evpn vni 200 json"),
        ("red", "show bgp l2vpn evpn vni 4000 json"),
    ):
        out = r1.vtysh_json(command)
        if out is None or "vni" not in out:
            return None
        shown[name] = out["rd"] if "rd" in out else ("none", out.get("rdNone"))
    segments = show_list(r1, "show bgp l2vpn evpn es json")
    for es in segments or []:
        if es.get("esi") == ESI:
            shown["es"] = es["rd"] if "rd" in es else ("none", es.get("rdNone"))
    if "es" not in shown:
        return None
    text = text_line(r1, "show bgp vrf RED vni", "RD:")
    if text is None:
        return None
    shown["red text"] = text_rd(text)
    evis = show_list(r1, "show bgp l2vpn evpn es-evi vni 100 json detail")
    for evi in evis or []:
        if evi.get("esi") == ESI and evi.get("vni") == 100:
            shown["es-evi"] = evi.get("esFragmentRd") or (
                "none",
                evi.get("esFragmentRdNone"),
            )
    text = text_line(r1, "show bgp l2vpn evpn es-evi vni 100 detail", "ES fragment RD:")
    if "es-evi" not in shown or text is None:
        return None
    shown["es-evi text"] = text_rd(text)
    return shown


def rds_shown_are(r1, want):
    """A check: r1 shows the RDs want (rds_shown()), the text form of RED
    and the ES-EVI's fragment RD as want has RED and the segment."""
    want = dict(want)
    want["red text"] = want["red"]
    want["es-evi"] = want["es-evi text"] = want["es"]

    def check():
        got = rds_shown(r1)
        if got is None:
            return "no answer of r1's shows"
        return None if got == want else "r1 shows %s, not %s" % (got, want)

    return check


#
# the kernel and the configuration of the objects
#


def make_devices(r1):
    "VRF RED with L3VNI 4000 and a connected prefix, br0 with VNIs 100, 200, hostbond1."
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    r1.cmd_raises("ip link add lored type dummy")
    r1.cmd_raises("ip link set lored master RED")
    r1.cmd_raises("ip addr add 10.99.0.1/24 dev lored")
    r1.cmd_raises("ip link set lored up")
    r1.cmd_raises("ip link add br4000 address %s type bridge stp_state 0" % RMAC)
    r1.cmd_raises("ip link set br4000 master RED")
    r1.cmd_raises("ip link set br4000 up")
    r1.cmd_raises(
        "ip link add vx4000 type vxlan id 4000 dstport 4789 local %s nolearning"
        % LO["r1"]
    )
    r1.cmd_raises("ip link set vx4000 master br4000 addrgenmode none")
    r1.cmd_raises("ip link set vx4000 up")

    r1.cmd_raises("ip link add br0 type bridge vlan_filtering 1 stp_state 0")
    r1.cmd_raises("ip link set br0 up")
    for vni in (100, 200):
        r1.cmd_raises("bridge vlan add vid %d dev br0 self" % vni)
        r1.cmd_raises(
            "ip link add vx%d type vxlan id %d dstport 4789 local %s nolearning"
            % (vni, vni, LO["r1"])
        )
        r1.cmd_raises("ip link set vx%d master br0 addrgenmode none" % vni)
        r1.cmd_raises("bridge vlan del vid 1 dev vx%d" % vni)
        r1.cmd_raises("bridge vlan add vid %d pvid untagged dev vx%d" % (vni, vni))
        r1.cmd_raises("ip link set vx%d up" % vni)
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br0")
    r1.cmd_raises("bridge vlan del vid 1 dev hostbond1")
    r1.cmd_raises("bridge vlan add vid 100 dev hostbond1")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.cmd_raises("ip link add d100 type dummy")
    r1.cmd_raises("ip link set d100 master br0")
    r1.cmd_raises("bridge vlan del vid 1 dev d100")
    r1.cmd_raises("bridge vlan add vid 100 pvid untagged dev d100")
    r1.cmd_raises("ip link set d100 up")
    r1.cmd_raises("bridge fdb add %s dev d100 vlan 100 master static" % HOST_MAC)


OBJECTS_CONFIG = (
    """configure terminal
vrf RED
 vni 4000
exit-vrf
interface hostbond1
 evpn mh es-id 1
 evpn mh es-sys-mac 44:38:39:ff:ff:01
exit
router bgp 65000
 address-family l2vpn evpn
  vni 200
   rd %s
  exit-vni
 exit-address-family
exit
router bgp 65000 vrf RED
 bgp router-id 10.0.0.1
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
"""
    % EXPLICIT_RD
)


#
# the tests
#


def test_session(tgen):
    "r1 and r2 peer, r1 sends nothing yet."
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(kinds_agree(tgen, {}), "r1 sends routes")


def test_fill(tgen):
    "The test holder takes every free index."
    out = tgen.gears["r1"].vtysh_cmd("test bgp rd-index hold-free")
    assert "indexes held by the test holder" in out, out
    count = int(out.split()[0])
    assert count > 65000, "only %d indexes held: %s" % (count, out)


def test_objects_without_index_send_nothing(tgen):
    """The segment, VNIs 100 and 200 and the tenant RED are made: r1 knows
    them all, r1 originates VNI 200's RT-3 under its configured RD and
    nothing else (none under the zero RD), r2 holds just that, and r1
    shows no RD for VNI 100, RED and the segment, because no index is
    free."""
    r1 = tgen.gears["r1"]
    make_devices(r1)
    r1.vtysh_cmd(OBJECTS_CONFIG)
    expect(lambda: r1_shows(r1), "r1 does not have the objects", count=90)
    expect(
        kinds_agree(tgen, {"rt3-200": {EXPLICIT_RD}}),
        "not VNI 200's RT-3 alone, under its configured RD",
        count=90,
    )
    none = ("none", NO_INDEX)
    expect(
        rds_shown_are(
            r1, {"vni100": none, "vni200": EXPLICIT_RD, "red": none, "es": none}
        ),
        "r1 shows an RD of an object without one",
    )


def test_explicit_rd_removed_sends_nothing(tgen):
    """VNI 200's configured RD is removed while it has no index: r2 loses
    its RT-3 and gets nothing under the zero RD in its place, r1 shows no
    RD for VNI 200."""
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
        "vni 200\nno rd %s\n" % EXPLICIT_RD
    )
    expect(kinds_agree(tgen, {}), "r1 originates routes")
    out = r1.vtysh_json("show bgp l2vpn evpn vni 200 json")
    assert out is not None and out.get("inKernel") == "True", (
        "VNI 200 went down: %s" % out
    )
    none = ("none", NO_INDEX)
    expect(
        rds_shown_are(r1, {"vni100": none, "vni200": none, "red": none, "es": none}),
        "r1 shows an RD of an object without one",
    )


def test_release_brings_each_object_up(tgen):
    """The test holder gives its indexes back: with no commit in between,
    r2 gets the RT-3 of VNIs 100 and 200, VNI 100's EAD per EVI route and
    MAC routes, the ES route and the EAD per ES route of the segment and
    the IP prefix route of RED, each kind under one RD of r1 with an
    index: the segment's two routes under one RD, VNI 100's three kinds
    under one RD, and VNI 100, VNI 200, RED and the segment each under its
    own. r1 shows each object with the RD its routes go under."""
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("test bgp rd-index release all")
    kinds = ("rt3-100", "ead-evi-100", "rt2-100", "rt3-200", "es", "ead-es", "rt5")

    def all_up():
        got = kinds_at(tgen.gears["r2"])
        if got is None:
            return "no answer of r2's bgpd"
        missing = [k for k in kinds if k not in got]
        extra = [k for k in got if k not in kinds]
        if missing or extra:
            return "r2 lacks %s, holds %s too: %s" % (missing, extra, got)
        if any(len(rds) != 1 for rds in got.values()):
            return "a kind under more than one RD: %s" % got
        rd = {k: next(iter(rds)) for k, rds in got.items()}
        for k in ("ead-evi-100", "rt2-100"):
            if rd[k] != rd["rt3-100"]:
                return "%s under %s, VNI 100's RT-3 under %s" % (
                    k,
                    rd[k],
                    rd["rt3-100"],
                )
        bad = [r for r in rd.values() if not r1_rd(r)]
        if bad:
            return "r2 holds routes under %s: %s" % (bad, got)
        if rd["es"] != rd["ead-es"]:
            return "the ES route and the EAD per ES route under %s and %s" % (
                rd["es"],
                rd["ead-es"],
            )
        objects = [rd["rt3-100"], rd["rt3-200"], rd["rt5"], rd["es"]]
        if len(set(objects)) != len(objects):
            return "two objects under one RD: %s" % rd
        return None

    expect(all_up, "not every object up after the release", count=90)
    expect(kinds_agree(tgen), "r2 does not hold what r1 originates")
    got = kinds_at(tgen.gears["r2"])
    expect(
        rds_shown_are(
            r1,
            {
                "vni100": next(iter(got["rt3-100"])),
                "vni200": next(iter(got["rt3-200"])),
                "red": next(iter(got["rt5"])),
                "es": next(iter(got["es"])),
            },
        ),
        "r1 shows another RD than its routes go under",
    )


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
