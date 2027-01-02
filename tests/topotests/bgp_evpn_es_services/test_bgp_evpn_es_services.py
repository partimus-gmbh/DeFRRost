#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The Ethernet segments of a leaf against its configuration and its bonds.

leaf1, leaf2 and leaf3 are VTEPs with full mesh iBGP on the switch s1, with
the bridges br100 and br200 (VNI 100 and 200) in the VRF RED. The host h1 has
a bond with a port to leaf1 and one to leaf2, which are their hostbond1. leaf2
has the segment A there for good. h3 is a host of leaf3.

leaf1 has the segments a test gives it. One promise holds in all of them: the
segments leaf1 serves are the ones configured at a bond that exists, at that
bond, whatever came first and whatever was there before. leaf3 sees what leaf1
says about them.

Each test starts from start(): leaf1 with hostbond1 (the port to h1) and
hostbond2 (a dummy device) in br100, and no segment.
"""

import json
import os
import re
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    datastore,
    edits_ok,
    native_edit_ok,
    native_edit_refused,
)
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAVES = ("leaf1", "leaf2", "leaf3")
LO = {"leaf1": "10.0.0.1", "leaf2": "10.0.0.2", "leaf3": "10.0.0.3"}
H1 = "10.10.100.11"
H3 = "10.10.100.13"
INTERFACES = "/frr-interface:lib"
FRR_CONF = "/etc/frr/frr.conf"
SERVICES = "/frr-services:services"
SYSMAC = "44:38:39:ff:ff:01"
# type 3: the system MAC and the local discriminator
A = "03:44:38:39:ff:ff:01:00:00:01"
B = "03:44:38:39:ff:ff:01:00:00:02"
OTHER_MAC = "03:44:38:39:ff:ff:09:00:00:01"
# the Ethernet tag of an A-D per ES route
MAX_ET = 4294967295
LEARNED = "00:00:5e:00:53:77"


def build_topo(tgen):
    "The leaves on s1, h1 behind leaf1-eth1 and leaf2-eth1, h3 behind leaf3-eth1."
    switch = tgen.add_switch("s1")
    for name in LEAVES:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", H1 + "/24", "via 10.10.100.1")
    tgen.add_host("h3", H3 + "/24", "via 10.10.100.1")
    for host, leaf in (("h1", "leaf1"), ("h1", "leaf2"), ("h3", "leaf3")):
        tgen.add_link(tgen.gears[host], tgen.gears[leaf])


def run(node, *commands):
    for command in commands:
        node.cmd_raises(command)


def add_bridge(leaf, vni, vrf="RED"):
    "br<vni> in RED with vxlan<vni>."
    run(
        leaf,
        "ip link add br%d type bridge" % vni,
        "ip link set br%d master %s" % (vni, vrf),
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[leaf.name]),
        "ip link set vxlan%d master br%d addrgenmode none" % (vni, vni),
        "bridge link set dev vxlan%d learning off" % vni,
        "ip link set br%d up" % vni,
        "ip link set vxlan%d up" % vni,
    )


def add_bond(leaf, name, port, bridge="br100"):
    "The bond name with port in it, up, a port of bridge."
    run(
        leaf,
        "ip link add %s type bond mode active-backup miimon 100" % name,
        "ip link set %s down" % port,
        "ip link set %s master %s" % (port, name),
        "ip link set %s master %s" % (name, bridge),
        "ip link set %s up" % name,
        "ip link set %s up" % port,
    )


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in LEAVES:
        leaf = tgen.gears[name]
        run(leaf, "ip link add RED type vrf table 10", "ip link set RED up")
        for vni in (4001, 100, 200):
            add_bridge(leaf, vni)
    add_bond(tgen.gears["leaf2"], "hostbond1", "leaf2-eth1")
    run(tgen.gears["leaf1"], "ip link add member2 type dummy")
    run(
        tgen.gears["leaf3"],
        "ip link set leaf3-eth1 master br100",
        "ip link set leaf3-eth1 up",
    )
    h1 = tgen.gears["h1"]
    run(
        h1,
        "ip addr flush dev h1-eth0",
        "ip link add bond0 type bond mode balance-xor miimon 100",
    )
    for port in ("h1-eth0", "h1-eth1"):
        run(h1, "ip link set %s down" % port, "ip link set %s master bond0" % port)
    run(h1, "ip link set bond0 up", "ip addr add %s/24 dev bond0" % H1)
    for name in LEAVES:
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=40):
    "check() returns None within count seconds."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


#
# what a test gives leaf1
#


def type3(esi):
    "The evpn-mh container of a type 3 ESI."
    octets = esi.split(":")
    return {
        "type-3": {
            "system-mac": ":".join(octets[1:7]),
            "local-discriminator": int("".join(octets[7:]), 16),
        }
    }


def type0(esi):
    "The evpn-mh container of an ESI given whole."
    return {"type-0": {"esi": esi}}


def with_segments(leaf, ports, form=type3):
    """The interfaces of leaf's configuration where each of ports has the
    segment its value names, None for no line of a segment at all."""
    running = datastore(leaf, "running", INTERFACES)
    lib = running.get("frr-interface:lib", {})
    entries = {e["name"]: e for e in lib.get("interface", [])}
    for name, esi in ports.items():
        entry = entries.setdefault(name, {"name": name})
        zebra = entry.setdefault("frr-zebra:zebra", {})
        zebra.pop("evpn-mh", None)
        if esi:
            zebra["evpn-mh"] = form(esi)
        elif not zebra:
            entry.pop("frr-zebra:zebra")
    lib["interface"] = list(entries.values())
    return {"frr-interface:lib": lib}


def configure(leaf, ports, form=type3):
    "with_segments() in one commit."
    native_edit_ok(leaf, "replace", INTERFACES, with_segments(leaf, ports, form))


def lines(leaf, port, *text):
    "Lines of the interface port, each its own change."
    config(
        leaf,
        "configure terminal\ninterface %s\n%s\nend\n" % (port, "\n".join(text)),
    )


def has_link(leaf, name):
    return (
        leaf.run("ip link show dev %s > /dev/null 2>&1; echo $?" % name).strip() == "0"
    )


def start(tgen):
    "leaf1 with hostbond1 and hostbond2 in br100 and no segment, none at leaf3."
    leaf1 = tgen.gears["leaf1"]
    running = datastore(leaf1, "running", INTERFACES)
    mine = [
        e["name"]
        for e in running.get("frr-interface:lib", {}).get("interface", [])
        if "evpn-mh" in e.get("frr-zebra:zebra", {})
    ]
    if mine:
        configure(leaf1, dict.fromkeys(mine))
    for name in ("hostbond1", "hostbond2", "hostbond3"):
        if has_link(leaf1, name):
            run(leaf1, "ip link del %s" % name)
    add_bond(leaf1, "hostbond1", "leaf1-eth1")
    add_bond(leaf1, "hostbond2", "member2")
    expect(segments_are(leaf1, {}), "no segment at leaf1")
    expect(peer_has(tgen, {}), "leaf3 has nothing of leaf1's segments")
    return leaf1


#
# what the leaves say
#


def local_segments(leaf):
    "zebra's local segments: the ESI and the port of each."
    out = leaf.vtysh_cmd("show evpn es json", isjson=True)
    return {e["esi"]: e.get("accessPort") for e in out if "local" in e.get("flags", [])}


def segments_are(leaf, want):
    "A check: the local segments of zebra are want, the ESI and the port of each."

    def check():
        have = local_segments(leaf)
        return None if have == want else "zebra has the segments %s" % json.dumps(have)

    return check


def segment(leaf, esi):
    out = leaf.vtysh_cmd("show evpn es %s json" % esi, isjson=True)
    return out[0] if isinstance(out, list) and out else out or {}


def routes(tgen, kind):
    """The EVPN routes of the kind ("ead" or "es") of leaf1 at leaf3: the
    prefix and its path."""
    out = tgen.gears["leaf3"].vtysh_cmd(
        "show bgp l2vpn evpn route detail type %s json" % kind, isjson=True
    )
    got = {}
    for rd, entries in out.items():
        if not isinstance(entries, dict):
            continue
        for prefix, entry in entries.items():
            if not isinstance(entry, dict):
                continue
            for path in entry.get("paths", []):
                for item in path if isinstance(path, list) else [path]:
                    hops = [n.get("ip") for n in item.get("nexthops", [])]
                    if LO["leaf1"] in hops and rd.startswith(LO["leaf1"] + ":"):
                        got[(rd, prefix)] = item
    return got


def peer_segments(tgen):
    """What leaf3 has of leaf1's segments: per ESI whether there is an ES
    route and an A-D per ES route, and the VNIs of its A-D per EVI routes."""
    got = {}
    for (_, prefix), _path in routes(tgen, "es").items():
        esi = re.search(r"(?:[0-9a-f]{2}:){9}[0-9a-f]{2}", prefix).group(0)
        got.setdefault(esi, {"es": False, "ead": False, "vnis": []})["es"] = True
    for (_, prefix), path in routes(tgen, "ead").items():
        esi = re.search(r"(?:[0-9a-f]{2}:){9}[0-9a-f]{2}", prefix).group(0)
        entry = got.setdefault(esi, {"es": False, "ead": False, "vnis": []})
        if "[%d]" % MAX_ET in prefix:
            entry["ead"] = True
            continue
        targets = path.get("extendedCommunity", {}).get("string", "")
        entry["vnis"] += [int(v) for v in re.findall(r"RT:65000:(\d+)", targets)]
        entry["vnis"].sort()
    return got


def peer_has(tgen, want, bypass=False):
    """A check: leaf3 has of leaf1 the segments want and no other, each with
    all its routes, the A-D per EVI routes for the VNIs want names. With
    bypass these are the only ones."""

    def check():
        have = peer_segments(tgen)
        full = {
            esi: {"es": not bypass, "ead": not bypass, "vnis": vnis}
            for esi, vnis in want.items()
        }
        return None if have == full else "leaf3 has %s" % json.dumps(have)

    return check


def ages(tgen):
    """When leaf3 got each route of leaf1's segments. bgpd makes it from two
    clocks in whole seconds, so the same route can be one second apart."""
    return {
        (kind,) + key: path["lastUpdate"]["epoch"]
        for kind in ("es", "ead")
        for key, path in routes(tgen, kind).items()
    }


def preference(tgen, esi):
    "The preference in leaf1's ES route of esi at leaf3."
    for (_, prefix), path in routes(tgen, "es").items():
        if esi in prefix:
            text = path.get("extendedCommunity", {}).get("string", "")
            found = re.search(r"DF: \(alg: 2, pref: (\d+)\)", text)
            return int(found.group(1)) if found else text
    return None


def lost(tgen, change, count=200):
    "How many of count pings of h3 to h1, one each 50 ms, change() costs."
    h3 = tgen.gears["h3"]
    expect(
        lambda: None
        if " 0% packet loss" in h3.run("ping -c 3 -W 1 %s" % H1)
        else "lost",
        "h3 reaches h1",
    )
    proc = h3.popen(["ping", "-i", "0.05", "-c", str(count), "-W", "1", H1])
    change()
    out, _ = proc.communicate(timeout=60)
    out = out.decode() if isinstance(out, bytes) else out
    sent, received = re.search(
        r"(\d+) packets transmitted, (\d+) received", out
    ).groups()
    return int(sent) - int(received)


#
# the order of the lines, the commits and the devices
#


@pytest.mark.parametrize("form", (type3, type0), ids=("system-mac", "esi"))
def test_two_bonds_swap_their_segments(tgen, form):
    "One commit gives each bond the segment of the other one."
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A, "hostbond2": B}, form)
    expect(segments_are(leaf1, {A: "hostbond1", B: "hostbond2"}), "both segments")
    configure(leaf1, {"hostbond1": B, "hostbond2": A}, form)
    expect(segments_are(leaf1, {A: "hostbond2", B: "hostbond1"}), "after the swap", 10)
    expect(peer_has(tgen, {A: [100], B: [100]}), "leaf3 after the swap")


@pytest.mark.parametrize(
    "old, new", (("hostbond1", "hostbond2"), ("hostbond2", "hostbond1"))
)
def test_segment_moves_to_another_bond(tgen, old, new):
    "One commit takes the segment from one bond and gives it to the other."
    leaf1 = start(tgen)
    configure(leaf1, {old: A})
    expect(segments_are(leaf1, {A: old}), "the segment at %s" % old)
    configure(leaf1, {old: None, new: A})
    expect(segments_are(leaf1, {A: new}), "after the move", 10)
    expect(peer_has(tgen, {A: [100]}), "leaf3 after the move")


@pytest.mark.parametrize("form", (type3, type0), ids=("system-mac", "esi"))
def test_segment_at_two_bonds_is_refused(tgen, form):
    """hostbond2 gets the segment of hostbond1 too, written the same way or
    as the whole ESI."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A})
    lib = with_segments(leaf1, {"hostbond2": A}, form)
    native_edit_refused(
        leaf1,
        "replace",
        INTERFACES,
        lib,
        "ESI already exists on a different interface",
        [INTERFACES],
    )
    expect(segments_are(leaf1, {A: "hostbond1"}), "after the refusal")


@pytest.mark.parametrize("first", ("bond", "lines"))
def test_bond_and_lines_in_either_order(tgen, first):
    "The preference is the default one."
    leaf1 = start(tgen)
    if first == "lines":
        configure(leaf1, {"hostbond3": B})
    run(leaf1, "ip link del hostbond2")
    add_bond(leaf1, "hostbond3", "member2")
    if first == "bond":
        configure(leaf1, {"hostbond3": B})
    expect(segments_are(leaf1, {B: "hostbond3"}), "the segment")
    expect(peer_has(tgen, {B: [100]}), "leaf3")
    assert preference(tgen, B) == 32767


@pytest.mark.parametrize("first", ("device", "lines"))
def test_device_that_is_no_bond(tgen, first):
    """The port of the lines is a dummy device: no segment. The bond of the
    same name that follows it has the segment."""
    leaf1 = start(tgen)
    run(leaf1, "ip link del hostbond2")
    if first == "lines":
        configure(leaf1, {"hostbond3": B})
    run(leaf1, "ip link add hostbond3 type dummy", "ip link set hostbond3 up")
    if first == "device":
        configure(leaf1, {"hostbond3": B})
    known = lambda: (
        None
        if leaf1.vtysh_cmd("show interface hostbond3 json", isjson=True)
        .get("hostbond3", {})
        .get("operationalStatus")
        == "up"
        else "zebra does not know hostbond3"
    )
    expect(known, "the dummy device at zebra")
    expect(segments_are(leaf1, {}), "a segment at a dummy device", 5)
    run(leaf1, "ip link del hostbond3")
    add_bond(leaf1, "hostbond3", "member2")
    expect(segments_are(leaf1, {B: "hostbond3"}), "the bond hostbond3")
    expect(peer_has(tgen, {B: [100]}), "leaf3 with the bond")


@pytest.mark.parametrize("when", ("before", "after", "unset"))
def test_bypass_and_the_segment(tgen, when):
    """The bypass of the port holds for its segment, whichever came first. In
    bypass the leaf sends no ES route and no A-D per ES route of it, the A-D
    per EVI route it does."""
    leaf1 = start(tgen)
    try:
        if when == "before":
            lines(leaf1, "hostbond2", "evpn mh bypass")
        lines(leaf1, "hostbond2", "evpn mh es-id 2", "evpn mh es-sys-mac %s" % SYSMAC)
        expect(segments_are(leaf1, {B: "hostbond2"}), "the segment")
        if when == "after":
            lines(leaf1, "hostbond2", "evpn mh bypass")
        want = when != "unset"
        check = lambda: (
            None
            if ("bypass" in segment(leaf1, B).get("flags", [])) == want
            else json.dumps(segment(leaf1, B))
        )
        expect(check, "bypass %s" % when, 5)
        expect(peer_has(tgen, {B: [100]}, want), "leaf3, bypass %s" % when)
    finally:
        if when != "unset":
            lines(leaf1, "hostbond2", "no evpn mh bypass")


#
# the bond changes under its segment
#


def test_bond_deleted_and_made_again(tgen):
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    expect(peer_has(tgen, {B: [100]}), "the segment")
    run(leaf1, "ip link del hostbond2")
    expect(segments_are(leaf1, {}), "without the bond")
    expect(peer_has(tgen, {}), "leaf3 without the bond")
    add_bond(leaf1, "hostbond2", "member2")
    expect(segments_are(leaf1, {B: "hostbond2"}), "the bond again")
    expect(peer_has(tgen, {B: [100]}), "leaf3 with the bond again")


def rename(leaf, old, new):
    "The port is down while its name changes."
    run(
        leaf,
        "ip link set %s down" % old,
        "ip link set %s name %s" % (old, new),
        "ip link set %s up" % new,
    )


def test_bond_renamed_and_back(tgen):
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    expect(peer_has(tgen, {B: [100]}), "the segment")
    rename(leaf1, "hostbond2", "hostbond3")
    expect(segments_are(leaf1, {}), "under another name")
    expect(peer_has(tgen, {}), "leaf3 with the bond under another name")
    rename(leaf1, "hostbond3", "hostbond2")
    expect(segments_are(leaf1, {B: "hostbond2"}), "under its name again")
    expect(peer_has(tgen, {B: [100]}), "leaf3 with the bond under its name again")


def test_bond_renamed_to_a_name_with_a_segment(tgen):
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B, "hostbond3": A})
    expect(peer_has(tgen, {B: [100]}), "the segment")
    rename(leaf1, "hostbond2", "hostbond3")
    expect(segments_are(leaf1, {A: "hostbond3"}), "under the new name")
    expect(peer_has(tgen, {A: [100]}), "leaf3 with the new name")


def test_bond_moves_to_another_bridge_and_vrf(tgen):
    """hostbond2 leaves br100 for br200, then for RED, where it is a routed
    port, and comes back. The segment stays, its VNIs follow the bridge."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    expect(peer_has(tgen, {B: [100]}), "in br100")
    run(leaf1, "ip link set hostbond2 master br200")
    expect(peer_has(tgen, {B: [200]}), "in br200")
    run(leaf1, "ip link set hostbond2 master RED")

    def no_vni():
        have = peer_segments(tgen).get(B, {})
        return None if have.get("vnis") == [] and have["es"] else json.dumps(have)

    expect(no_vni, "leaf3 with the port in RED")
    expect(segments_are(leaf1, {B: "hostbond2"}), "the port in RED")
    run(leaf1, "ip link set hostbond2 master br100")
    expect(peer_has(tgen, {B: [100]}), "in br100 again")


#
# the segment changes while it serves h1
#


def test_preference_changes_while_the_segment_serves(tgen):
    """leaf1 becomes the forwarder of h1's segment and gives it up again: its
    ES route carries the preference, no A-D route is sent again and h1 stays
    reachable."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A})
    expect(peer_has(tgen, {A: [100]}), "the segment")
    before = {k: v for k, v in ages(tgen).items() if k[0] == "ead"}

    def change(line, value):
        lines(leaf1, "hostbond1", line)
        expect(
            lambda: None if preference(tgen, A) == value else preference(tgen, A),
            "the preference %d" % value,
        )

    gone = lost(tgen, lambda: change("evpn mh es-df-pref 50000", 50000))
    gone += lost(tgen, lambda: change("no evpn mh es-df-pref", 32767))
    after = {k: v for k, v in ages(tgen).items() if k[0] == "ead"}
    assert after.keys() == before.keys()
    # the pings before the first change take two seconds: one sent again is later
    assert all(abs(after[k] - before[k]) <= 1 for k in before), (before, after)
    assert gone <= 2, "h3 lost %d pings to h1" % gone


def test_system_mac_changes_while_the_segment_serves(tgen):
    """leaf1's segment of h1 gets another system MAC and its own one again:
    leaf3 has the segment of now and no route of the one before."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A})
    expect(peer_has(tgen, {A: [100]}), "the segment")
    for mac, esi in (("44:38:39:ff:ff:09", OTHER_MAC), (SYSMAC, A)):
        gone = lost(
            tgen, lambda: lines(leaf1, "hostbond1", "evpn mh es-sys-mac %s" % mac)
        )
        topotest.logger.info("system MAC %s: h3 lost %d pings to h1", mac, gone)
        expect(segments_are(leaf1, {esi: "hostbond1"}), "the system MAC %s" % mac)
        expect(peer_has(tgen, {esi: [100]}), "leaf3, system MAC %s" % mac)


#
# daemons restart
#


@pytest.mark.parametrize("meanwhile", ("nothing", "lines", "bond"))
@pytest.mark.parametrize("daemon", ("zebra", "bgpd"))
def test_daemon_restarts(tgen, daemon, meanwhile):
    """zebra or bgpd is away while hostbond2 loses its lines, or goes: leaf3
    has the segments of now, and none that ended meanwhile."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A, "hostbond2": B})
    expect(peer_has(tgen, {A: [100], B: [100]}), "both segments")
    kill_router_daemons(tgen, "leaf1", [daemon], save_config=False)
    if meanwhile == "lines":
        configure(leaf1, {"hostbond2": None})
    elif meanwhile == "bond":
        run(leaf1, "ip link del hostbond2")
    start_router_daemons(tgen, "leaf1", [daemon])
    ports, vnis = {A: "hostbond1"}, {A: [100]}
    if meanwhile == "nothing":
        ports[B], vnis[B] = "hostbond2", [100]
    expect(peer_has(tgen, vnis), "leaf3 after the restart of %s" % daemon, 90)
    expect(segments_are(leaf1, ports), "zebra after the restart of %s" % daemon, 10)


def test_mgmtd_restarts(tgen):
    """zebra gets the same configuration again from a new mgmtd: the segment
    stays attached. A segment that is attached or detached takes the learned
    MACs of its port with it, so the one of hostbond2 is still there. bgpd
    ends with mgmtd and starts again."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    expect(peer_has(tgen, {B: [100]}), "the segment")
    run(leaf1, "bridge fdb add %s dev hostbond2 master dynamic" % LEARNED)

    def learned():
        out = json.loads(leaf1.run("bridge -j fdb show dev hostbond2") or "[]")
        return LEARNED in [entry["mac"] for entry in out]

    def known():
        have = segment(leaf1, B)
        return None if have.get("macCount") else json.dumps(have)

    expect(known, "the MAC at zebra")
    leaf1.vtysh_cmd("write memory")
    kill_router_daemons(tgen, "leaf1", ["mgmtd", "bgpd"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["mgmtd", "bgpd"])
    config_loads_ok(leaf1)
    expect(peer_has(tgen, {B: [100]}), "leaf3 after the restart", 90)
    expect(segments_are(leaf1, {B: "hostbond2"}), "zebra after the restart")
    assert learned(), "the MAC of hostbond2 is gone"
    configure(leaf1, {"hostbond2": None})
    expect(lambda: "still there" if learned() else None, "the MAC without the segment")


def test_domain_goes_and_comes(tgen):
    """Without an EVPN domain the segment stays at its port and leaf3 has
    nothing of it. The domain brings the routes, with no line at the port."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    expect(peer_has(tgen, {B: [100]}), "the segment")
    services = datastore(leaf1, "running", SERVICES)
    l3vpn = "/frr-vrf:vrf[name='RED']/frr-services:l3vpn"
    red = datastore(leaf1, "running", l3vpn)
    edits_ok(leaf1, [("delete", l3vpn, None), ("delete", SERVICES, None)])
    try:
        expect(peer_has(tgen, {}), "leaf3 without the domain")
        expect(segments_are(leaf1, {B: "hostbond2"}), "zebra without the domain", 5)
    finally:
        edits_ok(leaf1, [("merge", SERVICES, services), ("merge", l3vpn, red)])
    expect(peer_has(tgen, {B: [100]}), "leaf3 with the domain again")


def test_unknown_line_of_a_segment_in_the_stored_file(tgen):
    """vtysh names a line of an interface block that no command matches and
    submits nothing of the file to mgmtd: running is what it was."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    running = datastore(leaf1, "running", INTERFACES)
    leaf1.vtysh_cmd("write memory")
    saved = leaf1.cmd_raises("cat " + FRR_CONF)
    unknown = "evpn mh no-such-line 1"
    text = saved.replace(
        "interface hostbond2\n", "interface hostbond2\n %s\n" % unknown
    )
    assert text != saved
    write_daemon_file(leaf1, FRR_CONF, text)
    try:
        status, out, err = leaf1.net.cmd_status("vtysh -b -d mgmtd", warn=False)
    finally:
        write_daemon_file(leaf1, FRR_CONF, saved)
    assert status != 0, out + err
    assert unknown in out + err, out + err
    assert "was not submitted" in out + err, out + err
    assert datastore(leaf1, "running", INTERFACES) == running
    expect(segments_are(leaf1, {B: "hostbond2"}), "zebra after the refused load", 5)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
