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
import subprocess
import sys
import time

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn_segment import (
    add_segment_bridge,
    beside_segments,
    preference_ok,
    segment_entry,
    segment_path,
)
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    datastore,
    edit_ok,
    edit_refused,
    edits_ok,
)
from lib.md_cli import body, md, md_ok
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAVES = ("leaf1", "leaf2", "leaf3")
LO = {"leaf1": "10.0.0.1", "leaf2": "10.0.0.2", "leaf3": "10.0.0.3"}
H1 = "10.10.100.11"
H3 = "10.10.100.13"
SERVICES = "/frr-services:services"
FRR_CONF = "/etc/frr/frr.conf"
# a file on a router that a test writes for a command
FILE = "/tmp/es-services.txt"
CONVERT = os.path.join(CWD, "../../../tools/bgp-convert/convert.py")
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


def add_bond(leaf, name, port, bridge="vb100"):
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
        add_bridge(leaf, 4001)
        for vni in (100, 200):
            add_segment_bridge(leaf, vni, LO[name], "RED")
    add_bond(tgen.gears["leaf2"], "hostbond1", "leaf2-eth1")
    for member in ("member2", "member3"):
        run(tgen.gears["leaf1"], "ip link add %s type dummy" % member)
    run(
        tgen.gears["leaf3"],
        "ip link set leaf3-eth1 master vb100",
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


def segment_edits(ports):
    """The edits that give each of ports the segment its value names, None:
    the entry of the port goes."""
    return [
        (
            ("replace", segment_path(port), segment_entry(port, esi))
            if esi
            else ("remove", segment_path(port), None)
        )
        for port, esi in ports.items()
    ]


def entry_of(name, esi):
    "An entry without an interface."
    return {"frr-services:ethernet-segment": [{"name": name, "esi": esi}]}


def configured(leaf):
    "The entries of the segments of leaf."
    services = datastore(leaf, "running", SERVICES).get("frr-services:services", {})
    return services.get("ethernet-segment", [])


def configure(leaf, ports):
    "segment_edits() in one commit."
    edits_ok(leaf, segment_edits(ports))


def lines(leaf, port, *text):
    "Lines of the interface port, each its own change."
    config(
        leaf,
        "configure terminal\ninterface %s\n%s\nend\n" % (port, "\n".join(text)),
    )


def link_index(leaf, name):
    return json.loads(leaf.cmd_raises("ip -j link show dev %s" % name))[0]["ifindex"]


def has_link(leaf, name):
    return (
        leaf.run("ip link show dev %s > /dev/null 2>&1; echo $?" % name).strip() == "0"
    )


def start(tgen):
    "leaf1 with hostbond1 and hostbond2 in br100 and no segment, none at leaf3."
    leaf1 = tgen.gears["leaf1"]
    mine = [e["name"] for e in configured(leaf1)]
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


def member_is(leaf, member, bond):
    "A check: member is a member of bond in zebra."
    path = "/frr-interface:lib/interface[name='%s']/frr-zebra:zebra/state/bond" % member

    def check():
        read = leaf.vtysh_cmd("show mgmt get-data %s exact" % path)
        return None if '"%s"' % bond in read else "%s is in %s" % (member, read)

    return check


def state_is(leaf, esi, name, state):
    "A check: the entry of esi has the name and the state, in the show and in the model."
    path = segment_path(name) + "/attachment-state"

    def check():
        shown = [
            (e.get("name"), e.get("attachmentState"))
            for e in leaf.vtysh_cmd("show evpn es json", isjson=True)
            if e["esi"] == esi
        ]
        read = leaf.vtysh_cmd("show mgmt get-data %s exact" % path)
        good = shown == [(name, state)] and '"%s"' % state in read
        return None if good else "%s is shown as %s, read as %s" % (name, shown, read)

    return check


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


def settled_ages(tgen, esi):
    "ages() of the routes of esi, each more than three seconds old."

    def check():
        got = ages_of(tgen, esi)
        return None if got and time.time() - max(got.values()) > 3 else "too early"

    expect(check, "routes that are three seconds old")
    return ages_of(tgen, esi)


def ages_of(tgen, esi):
    return {key: when for key, when in ages(tgen).items() if esi in key[2]}


def assert_same_age(before, after):
    "No route came again. The clocks of ages() can be one second apart."
    assert after.keys() == before.keys()
    assert all(abs(after[k] - before[k]) <= 1 for k in before), (before, after)


def preference(tgen, esi):
    "The preference in leaf1's ES route of esi at leaf3."
    for (_, prefix), path in routes(tgen, "es").items():
        if esi in prefix:
            text = path.get("extendedCommunity", {}).get("string", "")
            found = re.search(r"DF: \(alg: 2, bmap: 0x4000 pref: (\d+)\)", text)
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


def swapped(what):
    "The two entries as they are, but with the values of what swapped."
    one, two = segment_entry("hostbond1", A), segment_entry("hostbond2", B)
    entries = [e["frr-services:ethernet-segment"][0] for e in (one, two)]
    entries[0][what], entries[1][what] = entries[1][what], entries[0][what]
    return [
        ("replace", segment_path(e["name"]), {"frr-services:ethernet-segment": [e]})
        for e in entries
    ]


@pytest.mark.parametrize("what", ("esi", "interface"))
def test_two_bonds_swap_their_segments(tgen, what):
    "One commit gives each bond the segment of the other one."
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A, "hostbond2": B})
    expect(segments_are(leaf1, {A: "hostbond1", B: "hostbond2"}), "both segments")
    edits_ok(leaf1, swapped(what))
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


@pytest.mark.parametrize("what", ("esi", "interface"))
def test_two_entries_with_one_segment_or_one_bond_are_refused(tgen, what):
    "The message names both entries and the value they share."
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A})
    entry = segment_entry(
        "second",
        A if what == "esi" else B,
        "hostbond2" if what == "esi" else "hostbond1",
    )
    edit_refused(
        leaf1,
        "replace",
        segment_path("second"),
        entry,
        "Ethernet segments hostbond1 and second have the same %s"
        % ("ESI " + A if what == "esi" else "interface hostbond1"),
        SERVICES,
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
        configure(leaf1, {"hostbond2": B})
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


def test_bond_made_again_fifty_times_in_one_batch(tgen):
    """zebra reads the ends and the beginnings of fifty bonds of one name in
    the kernel's order: the segment is at the last of them, a MAC there is one
    of its hosts, and nothing happens to the segment beside it."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A, "hostbond2": B})
    expect(peer_has(tgen, {A: [100], B: [100]}), "both segments")
    before = settled_ages(tgen, A)
    again = (
        "link del hostbond2",
        "link add hostbond2 type bond mode active-backup miimon 100",
        "link set member2 down",
        "link set member2 master hostbond2",
        "link set hostbond2 master vb100",
        "link set hostbond2 up",
        "link set member2 up",
    )
    first = link_index(leaf1, "hostbond2")
    write_daemon_file(leaf1, FILE, "\n".join(again * 50) + "\n")
    run(leaf1, "ip -batch %s" % FILE)
    last = link_index(leaf1, "hostbond2")
    assert last >= first + 50, (first, last)

    def index():
        shown = leaf1.vtysh_cmd("show interface hostbond2 json", isjson=True)
        have = shown.get("hostbond2", {}).get("index")
        return None if have == last else "%s, the kernel has %d" % (have, last)

    expect(index, "zebra's index of the bond")
    expect(state_is(leaf1, B, "hostbond2", "attached"), "the last bond")
    expect(segments_are(leaf1, {A: "hostbond1", B: "hostbond2"}), "both again")
    expect(peer_has(tgen, {A: [100], B: [100]}), "leaf3 with both")
    run(leaf1, "bridge fdb add %s dev hostbond2 master dynamic vlan 1" % LEARNED)
    expect(
        lambda: None if segment(leaf1, B).get("macCount") else "no MAC",
        "the MAC of the last bond",
    )
    assert_same_age(before, settled_ages(tgen, A))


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
    run(leaf1, "ip link set hostbond2 master vb200")
    expect(peer_has(tgen, {B: [200]}), "in br200")
    run(leaf1, "ip link set hostbond2 master RED")

    def no_vni():
        have = peer_segments(tgen).get(B, {})
        return None if have.get("vnis") == [] and have["es"] else json.dumps(have)

    expect(no_vni, "leaf3 with the port in RED")
    expect(segments_are(leaf1, {B: "hostbond2"}), "the port in RED")
    run(leaf1, "ip link set hostbond2 master vb100")
    expect(peer_has(tgen, {B: [100]}), "in br100 again")


#
# what an entry says of its segment
#


def test_an_entry_says_why_it_is_not_attached(tgen):
    """Without an interface, without a device, at a dummy device, at a bond:
    the entry has its state each time, and leaf3 knows only the last one."""
    leaf1 = start(tgen)
    run(leaf1, "ip link del hostbond2")
    edit_ok(leaf1, "replace", segment_path("seg"), entry_of("seg", B))
    expect(state_is(leaf1, B, "seg", "no-attachment"), "no interface")
    edit_ok(leaf1, "replace", segment_path("seg"), segment_entry("seg", B, "hostbond3"))
    expect(state_is(leaf1, B, "seg", "interface-missing"), "no device")
    run(leaf1, "ip link add hostbond3 type dummy", "ip link set hostbond3 up")
    expect(state_is(leaf1, B, "seg", "not-a-bond"), "a dummy device")
    expect(segments_are(leaf1, {}), "no segment so far")
    expect(peer_has(tgen, {}), "leaf3 so far")
    run(leaf1, "ip link del hostbond3")
    expect(state_is(leaf1, B, "seg", "interface-missing"), "no device again")
    add_bond(leaf1, "hostbond3", "member2")
    expect(state_is(leaf1, B, "seg", "attached"), "the bond")
    expect(peer_has(tgen, {B: [100]}), "leaf3 with the bond")


def test_an_entry_gets_another_name(tgen):
    "The name is of the configuration alone: no route is sent again."
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A})
    expect(peer_has(tgen, {A: [100]}), "the segment")
    # from here on a route that is sent again has another age
    before = settled_ages(tgen, A)
    edits_ok(
        leaf1,
        [
            ("delete", segment_path("hostbond1"), None),
            ("replace", segment_path("seg"), segment_entry("seg", A, "hostbond1")),
        ],
    )
    expect(state_is(leaf1, A, "seg", "attached"), "the new name")
    assert_same_age(before, ages_of(tgen, A))


def test_an_entry_goes(tgen):
    "The segment goes with its entry, the bond stays an open port."
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A, "hostbond2": B})
    expect(peer_has(tgen, {A: [100], B: [100]}), "both segments")
    configure(leaf1, {"hostbond2": None})
    expect(segments_are(leaf1, {A: "hostbond1"}), "one is left")
    expect(peer_has(tgen, {A: [100]}), "leaf3 has one")


def test_a_bond_is_renamed_while_it_is_down(tgen):
    """The entry names a device: the segment leaves a bond that has another
    name, and is there again when the bond has its own one."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    expect(peer_has(tgen, {B: [100]}), "the segment")
    for old, new in (("hostbond2", "hostbond3"), ("hostbond3", "hostbond2")):
        run(
            leaf1,
            "ip link set %s down" % old,
            "ip link set %s name %s" % (old, new),
            "ip link set %s up" % new,
        )
        if new == "hostbond3":
            expect(state_is(leaf1, B, "hostbond2", "interface-missing"), "renamed")
            expect(member_is(leaf1, "member2", "hostbond3"), "the member")
            expect(peer_has(tgen, {}), "leaf3 with the other name")
    expect(segments_are(leaf1, {B: "hostbond2"}), "the first name again")
    expect(member_is(leaf1, "member2", "hostbond2"), "the member of the first name")
    expect(peer_has(tgen, {B: [100]}), "leaf3 with the first name again")


def test_a_bond_is_renamed_while_it_is_up(tgen):
    """The device leaves the segment of its old name and has that of its new
    name at once, with the bridge and the VLANs it never lost. A new bond of
    the old name gets the segment that waits for it, and each entry that goes
    takes its own segment alone."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B, "hostbond3": A})
    expect(state_is(leaf1, A, "hostbond3", "interface-missing"), "no such bond yet")
    expect(peer_has(tgen, {B: [100]}), "the segment")
    run(leaf1, "ip link set hostbond2 name hostbond3")
    expect(state_is(leaf1, B, "hostbond2", "interface-missing"), "the old name")
    expect(state_is(leaf1, A, "hostbond3", "attached"), "the new name")
    expect(segments_are(leaf1, {A: "hostbond3"}), "one bond, one segment")
    expect(member_is(leaf1, "member2", "hostbond3"), "the member")
    expect(peer_has(tgen, {A: [100]}), "leaf3 with the new name")
    add_bond(leaf1, "hostbond2", "member3")
    expect(
        segments_are(leaf1, {A: "hostbond3", B: "hostbond2"}),
        "a new bond of the old name",
    )
    expect(peer_has(tgen, {A: [100], B: [100]}), "leaf3 with both")
    configure(leaf1, {"hostbond3": None})
    expect(segments_are(leaf1, {B: "hostbond2"}), "without the renamed one")
    expect(peer_has(tgen, {B: [100]}), "leaf3 without the renamed one")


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

    def change(value, wanted):
        preference_ok(leaf1, "hostbond1", value)
        expect(
            lambda: None if preference(tgen, A) == wanted else preference(tgen, A),
            "the preference %d" % wanted,
        )

    gone = lost(tgen, lambda: change(50000, 50000))
    gone += lost(tgen, lambda: change(None, 32767))
    after = {k: v for k, v in ages(tgen).items() if k[0] == "ead"}
    assert after.keys() == before.keys()
    # the pings before the first change take two seconds: one sent again is later
    assert all(abs(after[k] - before[k]) <= 1 for k in before), (before, after)
    assert gone <= 2, "h3 lost %d pings to h1" % gone


def test_esi_changes_while_the_segment_serves(tgen):
    """leaf1's segment of h1 gets another ESI and its own one again:
    leaf3 has the segment of now and no route of the one before."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A})
    expect(peer_has(tgen, {A: [100]}), "the segment")
    for esi in (OTHER_MAC, A):
        gone = lost(tgen, lambda: configure(leaf1, {"hostbond1": esi}))
        topotest.logger.info("ESI %s: h3 lost %d pings to h1", esi, gone)
        expect(segments_are(leaf1, {esi: "hostbond1"}), "the ESI %s" % esi)
        expect(peer_has(tgen, {esi: [100]}), "leaf3, ESI %s" % esi)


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


def test_zebra_restarts_and_the_routes_stay(tgen):
    """bgpd keeps the segments of a zebra that ends until the next one has
    told all of its own. They are attached by then, so leaf3 is told nothing.
    The segment that is configured last says that bgpd has read so far."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A})
    expect(peer_has(tgen, {A: [100]}), "the segment")
    before = settled_ages(tgen, A)
    leaf1.vtysh_cmd("write memory")
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(segments_are(leaf1, {A: "hostbond1"}), "zebra after its restart")
    configure(leaf1, {"hostbond2": B})
    expect(peer_has(tgen, {A: [100], B: [100]}), "the next segment", 90)
    assert_same_age(before, settled_ages(tgen, A))


def test_mgmtd_restarts(tgen):
    """zebra gets the same configuration again from a new mgmtd: the segment
    stays attached. A segment that is attached or detached takes the learned
    MACs of its port with it, so the one of hostbond2 is still there. bgpd
    ends with mgmtd and starts again."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    expect(peer_has(tgen, {B: [100]}), "the segment")
    run(leaf1, "bridge fdb add %s dev hostbond2 master dynamic vlan 1" % LEARNED)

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
    edits_ok(leaf1, [("delete", l3vpn, None), beside_segments(leaf1)])
    try:
        expect(peer_has(tgen, {}), "leaf3 without the domain")
        expect(segments_are(leaf1, {B: "hostbond2"}), "zebra without the domain", 5)
    finally:
        edits_ok(leaf1, [("merge", SERVICES, services), ("merge", l3vpn, red)])
    expect(peer_has(tgen, {B: [100]}), "leaf3 with the domain again")


@pytest.mark.parametrize("missing", ("domain", "bridge domain"))
def test_an_entry_before_its_domain(tgen, missing):
    """An entry that comes while there is no EVPN domain is attached and not
    announced. Without a bridge domain at its bond only the ES route is sent:
    the A-D routes are for the VNIs of a segment. What was missing brings the
    rest, with no change of the entry."""
    leaf1 = start(tgen)
    services = datastore(leaf1, "running", SERVICES)
    l3vpn = "/frr-vrf:vrf[name='RED']/frr-services:l3vpn"
    red = datastore(leaf1, "running", l3vpn)
    if missing == "domain":
        gone = [("delete", l3vpn, None), ("delete", SERVICES, None)]
        back = [("merge", SERVICES, services), ("merge", l3vpn, red)]
        without = {}
    else:
        gone = [("delete", SERVICES + "/vpls[name='bd100']", None)]
        back = [("merge", SERVICES, services)]
        without = {B: {"es": True, "ead": False, "vnis": []}}
    edits_ok(leaf1, gone)
    try:
        configure(leaf1, {"hostbond2": B})
        expect(state_is(leaf1, B, "hostbond2", "attached"), "the entry")
        expect(segments_are(leaf1, {B: "hostbond2"}), "zebra without the %s" % missing)
        expect(
            lambda: None if peer_segments(tgen) == without else peer_segments(tgen),
            "leaf3 without the %s" % missing,
        )
    finally:
        edits_ok(leaf1, back)
    expect(peer_has(tgen, {B: [100]}), "leaf3 with the %s" % missing)


#
# what was stored before the segments were entries
#


def test_rollback_to_a_record_with_a_line_of_a_segment(tgen):
    """A record of the commit history that holds a node of the lines is
    refused as a whole: running and the segments are what they were."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond1": A})
    configure(leaf1, {"hostbond2": B})
    running = datastore(leaf1, "running", SERVICES)
    history = body(md_ok(leaf1, ["/show mgmt commit-history"]))
    slots = dict(
        words[:2] for words in map(str.split, history.splitlines()) if len(words) > 1
    )
    path = "/var/lib/frr/commit-%s.json" % slots["1"]
    record = json.loads(leaf1.cmd_raises("cat " + path))
    interfaces = record.setdefault("frr-interface:lib", {}).setdefault("interface", [])
    names = [entry["name"] for entry in interfaces]
    assert "hostbond2" not in names, names
    line = {"type-3": {"system-mac": SYSMAC, "local-discriminator": 2}}
    interfaces.append(
        {"name": "hostbond2", "frr-zebra:zebra": {"evpn-mh": line}},
    )
    write_daemon_file(leaf1, FILE, json.dumps(record))
    # the record belongs to mgmtd's user, root here has no override
    run(leaf1, "runuser -u frr -- sh -c 'cat > %s' < %s" % (path, FILE))
    out = md(leaf1, ["edit-config exclusive", "rollback 1", "commit", "quit-config"])
    assert "The commit %s does not parse" % slots["1"] in out, out
    assert datastore(leaf1, "running", SERVICES) == running
    expect(segments_are(leaf1, {A: "hostbond1", B: "hostbond2"}), "zebra", 5)


def converted(text, tmp_path):
    "What the converter makes of the text of a stored file."
    path = tmp_path / "frr.conf"
    path.write_text(text)
    done = subprocess.run(
        [sys.executable, CONVERT, "file", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout != text
    return done.stdout


def boot(tgen, text):
    """All daemons of leaf1 start with text as the stored file. The status and
    the output of its load."""
    leaf1 = tgen.gears["leaf1"]
    daemons = ["zebra", "bgpd", "staticd", "mgmtd"]
    kill_router_daemons(tgen, "leaf1", daemons, save_config=False)
    write_daemon_file(leaf1, FRR_CONF, text)
    leaf1.net.config_loads = []
    start_router_daemons(tgen, "leaf1", daemons)
    loads, leaf1.net.config_loads = leaf1.net.config_loads, []
    assert len(loads) == 1, loads
    return loads[0]


def test_boot_with_the_lines_of_a_segment(tgen, tmp_path):
    """leaf1 starts with a stored file from before: the load names the line,
    and nothing that mgmtd holds is there, no segment and no service. The
    same file through the converter makes the node whole, and the segment has
    the ESI and the preference of the lines."""
    leaf1 = start(tgen)
    with open(os.path.join(CWD, "leaf1/frr.conf"), encoding="utf-8") as conf:
        new = conf.read()
    delay = "evpn mh startup-delay 0\n"
    old = new.replace(
        delay,
        delay
        + "!\ninterface hostbond1\n evpn mh es-df-pref 50000\n evpn mh es-id 1\n"
        + " evpn mh es-sys-mac %s\nexit\n" % SYSMAC,
    )
    assert old != new
    try:
        status, out = boot(tgen, old)
        assert status != 0, out
        assert "evpn mh es-id 1" in out, out
        assert "was not submitted" in out, out
        assert datastore(leaf1, "running", SERVICES) == {}
        whole = leaf1.vtysh_cmd("show mgmt backend-adapter all")
        assert re.search(r"Running-Config:\s*not whole", whole), whole
        expect(segments_are(leaf1, {}), "zebra with the old file", 5)
        expect(peer_has(tgen, {}), "leaf3 with the old file")
    finally:
        status, out = boot(tgen, converted(old, tmp_path))
    assert status == 0, out
    expect(peer_has(tgen, {A: [100]}), "leaf3 with the converted file", 90)
    expect(segments_are(leaf1, {A: "hostbond1"}), "zebra with the converted file")
    assert preference(tgen, A) == 50000


def test_unknown_line_of_a_segment_in_the_stored_file(tgen):
    """vtysh names a line of an interface block that no command matches, here
    one of a file that needs its conversion, and submits nothing of the file
    to mgmtd: running is what it was."""
    leaf1 = start(tgen)
    configure(leaf1, {"hostbond2": B})
    running = datastore(leaf1, "running", SERVICES)
    leaf1.vtysh_cmd("write memory")
    saved = leaf1.cmd_raises("cat " + FRR_CONF)
    unknown = "evpn mh es-id 1"
    delay = "evpn mh startup-delay 0\n"
    text = saved.replace(delay, delay + "interface hostbond2\n %s\nexit\n!\n" % unknown)
    assert text != saved
    write_daemon_file(leaf1, FRR_CONF, text)
    try:
        status, out, err = leaf1.net.cmd_status("vtysh -b -d mgmtd", warn=False)
    finally:
        write_daemon_file(leaf1, FRR_CONF, saved)
    assert status != 0, out + err
    assert unknown in out + err, out + err
    assert "was not submitted" in out + err, out + err
    assert datastore(leaf1, "running", SERVICES) == running
    expect(segments_are(leaf1, {B: "hostbond2"}), "zebra after the refused load", 5)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
