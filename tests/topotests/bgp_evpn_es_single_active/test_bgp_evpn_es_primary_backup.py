#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf that has no port on a single-active Ethernet segment follows what the
nodes of the segment say of each EVI: "primary" (P) and "backup" (B) in the L2
attributes of their A-D per EVI routes (RFC 7432bis 7.11, 8.6, 14.1.1).

- Frames for the hosts of an EVI go to the node that says P there, also to one
  that has not reported them. When it goes they go to the one that says B, by a
  change of the groups alone.
- Where no bit names a node they go to the reporter of the host, or to the one
  other node when it has gone.
- Bridged and routed frames go the same way.

lib/evpn_es_word.py has the combinations with the answer to each, the topology
is that of single_active.py.
"""

import functools
import json
import os
import re
import subprocess
import sys

import pytest
from lib import evpn_es_word, topotest
from lib import evpn_wire as wire
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import single_active as lab
from single_active import (
    ESI,
    H1,
    H2,
    H3,
    LAYERS,
    V,
    W,
    X,
    announce,
    announce_and_wait,
    announce_from_nothing,
    bridged,
    ead_es,
    ead_evi,
    expect,
    forwarded,
    nexthops,
    report,
    route,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LIMIT = 10
UNRESOLVED = "10.99.0.3"
NONE = ()
NEITHER = (wire.l2_attr_ec(),)
P = (wire.l2_attr_ec(wire.L2_PRIMARY),)
B = (wire.l2_attr_ec(wire.L2_BACKUP),)
ATTRIBUTES = {
    "none": NONE,
    "0": NEITHER,
    "P": P,
    "B": B,
    "PB": (wire.l2_attr_ec(wire.L2_PRIMARY | wire.L2_BACKUP),),
    "P+": (
        wire.l2_attr_ec(
            wire.L2_PRIMARY | wire.L2_CONTROL_WORD | wire.L2_FLOW_LABEL, 9000
        ),
    ),
    "two": NEITHER + P,
}
# a host of each node in the VNI 200, by which the tenant knows its router MAC
AT = {
    node: (
        "00:00:5e:00:53:2%d" % n,
        ("10.10.200.2%d" % n, "2001:db8:200::2%d" % n),
        200,
    )
    for n, node in enumerate((V, W, X, UNRESOLVED))
}
# a host of a VLAN that the leaf does not have
H9 = ("00:00:5e:00:53:39", ("10.10.90.39", "2001:db8:900::39"), 900)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.start(request)


def says(node, attributes, vnis=(100, 200)):
    "The A-D routes of node, single-active, with its L2 attributes."
    return [ead_es(node, True)] + ead_evi(node, vnis, attributes)


def known(*nodes):
    "What tells the tenant the router MACs of nodes."
    return [r for node in nodes for r in report(node, AT[node])]


def goes_to(leaf, host, nodes, what, l2=True, l3=True):
    "Frames for host go to nodes within LIMIT seconds and stay there."
    check = forwarded(leaf, host, nodes, l2, l3)
    topotest.expect_within(check, None, LIMIT, what, wait=0.2)
    for _ in range(5):
        topotest.sleep(0.2, "they stay there")
        assert check() is None, "%s: %s" % (what, check())


def group_of(leaf, host, l3):
    "The numbers of the groups the kernel has for the host."
    mac, addresses, vni = host
    if not l3:
        rows = json.loads(leaf.run("bridge -j fdb show dev vxlan%d" % vni) or "[]")
        return [r["nhid"] for r in rows if r.get("mac") == mac and "nhid" in r]
    out = []
    for address in addresses:
        six, bits = ("-6", 128) if ":" in address else ("-4", 32)
        show = "ip -j %s route show table 10 exact %s/%d" % (six, address, bits)
        out += [r["nhid"] for r in json.loads(leaf.run(show) or "[]") if "nhid" in r]
    return out


class KernelWatch:
    """The changes of the leaf's rows of its VXLAN devices, its routes and its
    next hops, one line each, from now on. The kernel tells the routes of a group
    that gets another member as if they were written: not in this time."""

    NOTICES = "sysctl -qw net.ipv4.nexthop_compat_mode=%d"

    COMMANDS = {
        "fdb": ["bridge", "monitor", "fdb"],
        "route": ["ip", "-o", "monitor", "route"],
        "nexthop": ["ip", "-o", "monitor", "nexthop"],
    }
    count = 0

    def __init__(self, tgen, *kinds):
        self.leaf = tgen.gears["leaf"]
        self.leaf.cmd_raises(self.NOTICES % 0)
        self.procs, self.paths, self.marks = {}, {}, 0
        for kind in kinds:
            KernelWatch.count += 1
            name = "watch-%s-%d.txt" % (kind, KernelWatch.count)
            self.paths[kind] = os.path.join(tgen.logdir, name)
            with open(self.paths[kind], "w", encoding="utf-8") as out:
                self.procs[kind] = self.leaf.popen(
                    self.COMMANDS[kind], stdout=out, stderr=subprocess.STDOUT
                )
        self.settle()

    def settle(self):
        "What the kernel did before now is in the files."
        for kind in self.procs:
            topotest.expect_within(
                functools.partial(self._marked, kind), None, 30, "a mark", wait=0.2
            )

    def _marked(self, kind):
        self.marks += 1
        high, low = divmod(KernelWatch.count * 256 + self.marks, 256)
        if kind == "fdb":
            sign = "02:ff:00:00:%02x:%02x" % (high, low)
            change, more = "bridge fdb %s " + sign + " dev vxlan200 master", " static"
        elif kind == "route":
            sign = "198.51.%d.%d" % (high, low)
            change, more = "ip route %s blackhole " + sign + "/32 table 999", ""
        else:
            sign = str(900000 + high * 256 + low)
            change, more = "ip nexthop %s id " + sign, " blackhole"
        self.leaf.cmd_raises(change % "add" + more)
        self.leaf.cmd_raises(change % "del")
        return None if any(sign in l for l in self.lines(kind)) else "not yet"

    def lines(self, kind):
        with open(self.paths[kind], encoding="utf-8") as f:
            return f.read().splitlines()

    def about(self, *words):
        "The lines that have one of words as a word of their own."
        self.settle()
        wanted = set(words)
        return [
            line
            for kind in self.procs
            for line in self.lines(kind)
            if wanted & set(re.split(r"[\s/]+", line))
        ]

    def stop(self):
        for proc in self.procs.values():
            proc.terminate()
            proc.wait(timeout=10)
        self.leaf.cmd_raises(self.NOTICES % 1)


#
# the cases
#


@LAYERS
@pytest.mark.parametrize(
    "row",
    # test_two_address_families has the others
    [r for r in evpn_es_word.ROWS if "6" not in {s.per_es for s in r.says.values()}],
    ids=lambda row: row.name,
)
def test_combination(tgen, row, l2, l3):
    """What the nodes say of the EVI names the node the frames go to. It withdraws
    its A-D per ES route: they go to the next one."""
    address = dict(zip(evpn_es_word.NODES, (V, W, X)))
    for name, word in row.says.items():
        if word.per_es == "U":
            address[name] = UNRESOLVED

    def routes(state):
        out = []
        for name, word in state.items():
            node = address[name]
            if word.per_es != "-":
                out.append(ead_es(node, word.per_es != "A"))
            if word.per_evi == "-" and word.per_es != "-":
                out += ead_evi(node, (200,))
            elif word.per_evi not in ("-", "x"):
                out += ead_evi(node, attributes=ATTRIBUTES[word.per_evi])
        return out

    leaf = tgen.gears["leaf"]
    hosts = report(address[row.reporter], H1) + known(*address.values())
    announce_from_nothing(tgen)
    announce_and_wait(tgen, routes(row.says), hosts)
    _, _, to, then = evpn_es_word.answers(row)
    goes_to(leaf, H1, [address[n] for n in to], "all are there", l2, l3)
    if then == evpn_es_word.OPEN:
        return
    left = evpn_es_word.without(row.says, min(to))
    announce_and_wait(tgen, routes(left), hosts)
    what = "%s has withdrawn" % address[min(to)]
    goes_to(leaf, H1, [address[n] for n in then], what, l2, l3)


@LAYERS
def test_primary_moves(tgen, l2, l3):
    """The hosts stay with V, which says that it is not the primary. W is, then X."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1) + known(W, X)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, says(V, NEITHER), says(W, P), says(X, NEITHER), hosts)
    goes_to(leaf, H1, [W], "W is the primary", l2, l3)
    announce_and_wait(tgen, says(V, NEITHER), says(W, NEITHER), says(X, P), hosts)
    goes_to(leaf, H1, [X], "X is the primary", l2, l3)


@LAYERS
def test_backup_of_three(tgen, l2, l3):
    """The primary withdraws its A-D per ES route: the same groups lead to the
    backup, and the host is not written."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1) + known(W, X)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, says(V, P), says(W, B), says(X, NEITHER), hosts)
    goes_to(leaf, H1, [V], "the primary", l2, l3)
    before = group_of(leaf, H1, l3)
    assert before, "H1 has no group"
    watch = KernelWatch(tgen, "route" if l3 else "fdb")
    try:
        left = ead_evi(V, attributes=P)
        announce_and_wait(tgen, left, says(W, B), says(X, NEITHER), hosts)
        goes_to(leaf, H1, [W], "the backup", l2, l3)
        assert group_of(leaf, H1, l3) == before
        written = watch.about(*(H1[1] if l3 else H1[:1]))
        assert not written, "H1 is written: %s" % written
    finally:
        watch.stop()


@LAYERS
def test_primary_of_three_goes(tgen, l2, l3):
    """V, which reports the host, and X are left and nobody says that it is the
    backup: the host goes to V and is at no moment without a way."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1) + known(W, X)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, says(V, NEITHER), says(W, P), says(X, NEITHER), hosts)
    goes_to(leaf, H1, [W], "the primary", l2, l3)
    watch = KernelWatch(tgen, "route" if l3 else "fdb")
    try:
        left = ead_evi(W, attributes=P)
        announce_and_wait(tgen, says(V, NEITHER), left, says(X, NEITHER), hosts)
        goes_to(leaf, H1, [V], "the reporter", l2, l3)
        written = watch.about(*(H1[1] if l3 else H1[:1]))
        gone = [line for line in written if line.startswith("Deleted")]
        assert not gone, "H1 was without a way: %s" % gone
    finally:
        watch.stop()


@LAYERS
def test_two_primaries(tgen, l2, l3):
    """V and W say that they are the primary: the hosts of both go to the one with
    the lower address, until one of the two takes it back."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1) + report(W, H2) + known(V, W)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, says(V, P), says(W, P), hosts)
    for host in (H1, H2):
        goes_to(leaf, host, [V], "the lower address", l2, l3)
    announce_and_wait(tgen, says(V, NEITHER), says(W, P), hosts)
    for host in (H1, H2):
        goes_to(leaf, host, [W], "V has taken it back", l2, l3)
    announce_and_wait(tgen, says(V, P), says(W, NEITHER), hosts)
    for host in (H1, H2):
        goes_to(leaf, host, [V], "W has taken it back", l2, l3)


def test_each_vlan_its_primary(tgen):
    """The VNI 100 has V as its primary and the VNI 200 has W. The primary of the
    VNI 100 moves to W: no row, route or group of the VNI 200 is written."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1, AT[V]) + report(W, H2, H3)

    def nodes(first, second):
        "What V and W say of the VNI 100, then the primary of the VNI 200 is W."
        return [
            [ead_es(V, True), ead_es(W, True)],
            ead_evi(V, (100,), first) + ead_evi(V, (200,), NEITHER),
            ead_evi(W, (100,), second) + ead_evi(W, (200,), P),
        ]

    announce_from_nothing(tgen)
    announce_and_wait(tgen, *nodes(P, NEITHER), hosts)
    for host in (H1, H2):
        goes_to(leaf, host, [V], "the VNI 100")
    for host in (H3, AT[V]):
        goes_to(leaf, host, [W], "the VNI 200")
    watch = KernelWatch(tgen, "fdb", "route")
    try:
        announce_and_wait(tgen, *nodes(NEITHER, P), hosts)
        for host in (H1, H2, H3, AT[V]):
            goes_to(leaf, host, [W], "W is the primary of both")
        for host in (H3, AT[V]):
            written = watch.about(host[0], *host[1])
            assert not written, "a host of the VNI 200 is written: %s" % written
    finally:
        watch.stop()


def test_router_mac_of_the_primary(tgen):
    """The primary has reported no host of the tenant, which so does not know its
    router MAC: no host route, packets take the route of the subnet. It comes with
    a host of the primary."""
    leaf = tgen.gears["leaf"]
    nodes = says(V, NEITHER) + says(W, P)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, report(V, H1))
    goes_to(leaf, H1, [W], "the MAC", l3=False)
    goes_to(leaf, H1, None, "no host route", l2=False)
    announce_and_wait(tgen, nodes, report(V, H1), known(W))
    goes_to(leaf, H1, [W], "the router MAC is known")


@pytest.mark.parametrize("group", (None, "enable", "disable"))
@pytest.mark.parametrize("ead_evi_receive", (None, "enable", "disable"))
@LAYERS
def test_settings(tgen, group, ead_evi_receive, l2, l3):
    """Each state of the two settings: the bits are read in all of them. A host
    route without a group goes to its reporter."""
    leaf = announce_from_nothing(
        tgen,
        es_host_routes_use_nexthop_group=group,
        ead_evi_receive=ead_evi_receive,
    )
    hosts = report(V, H1) + known(W)
    announce_and_wait(tgen, says(V, NEITHER), says(W, P), hosts)
    node = V if l3 and group == "disable" else W
    goes_to(leaf, H1, [node], "groups %s" % group, l2, l3)


@LAYERS
def test_attributes_appear_without_a_bit(tgen, l2, l3):
    """W says that it is the backup. V says nothing and keeps its hosts, until it
    says that it is neither the primary nor the backup."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1) + known(W)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, says(V, NONE), says(W, B), hosts)
    goes_to(leaf, H1, [V], "V says nothing", l2, l3)
    announce_and_wait(tgen, says(V, NEITHER), says(W, B), hosts)
    goes_to(leaf, H1, [W], "V has said that it is closed", l2, l3)


@LAYERS
def test_node_leaves_one_evi(tgen, l2, l3):
    """V, the primary of both VNIs, has an A-D per ES route for each and withdraws
    that of the VNI 100: its hosts go to the backup, those of the VNI 200 stay and
    are not written."""
    leaf = tgen.gears["leaf"]
    evis = ead_evi(V, attributes=P) + says(W, B)
    per_es = [ead_es(V, True, (100,)), ead_es(V, True, (200,), 6)]
    hosts = report(V, H1, H3) + known(W)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, per_es, evis, hosts)
    for host in (H1, H3):
        goes_to(leaf, host, [V], "V is in both", l2, l3)
    watch = KernelWatch(tgen, "route" if l3 else "fdb")
    try:
        announce_and_wait(tgen, per_es[1:], evis, hosts)
        goes_to(leaf, H1, [W], "V has left the VNI 100", l2, l3)
        goes_to(leaf, H3, [V], "V is in the VNI 200", l2, l3)
        written = watch.about(*(H3[1] if l3 else H3[:1]))
        assert not written, "H3 is written: %s" % written
    finally:
        watch.stop()


@LAYERS
def test_last_ead_route_of_the_evi_goes(tgen, l2, l3):
    """The nodes withdraw all A-D routes of the VNI 100, which stays: its hosts go to
    their reporter. The VNI 200 keeps its primary. Then the VNI 100 has one again."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1, H3) + known(W)
    both = says(V, NEITHER) + says(W, P)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, both, hosts)
    for host in (H1, H3):
        goes_to(leaf, host, [W], "the primary", l2, l3)
    one = [ead_es(V, True, (200,)), ead_es(W, True, (200,))]
    one += ead_evi(V, (200,), NEITHER) + ead_evi(W, (200,), P)
    announce_and_wait(tgen, one, hosts)
    goes_to(leaf, H1, [V], "nobody says anything of the VNI 100", l2, l3)
    goes_to(leaf, H3, [W], "the primary of the VNI 200", l2, l3)
    announce_and_wait(tgen, both, hosts)
    goes_to(leaf, H1, [W], "the VNI 100 has a primary again", l2, l3)


@pytest.mark.parametrize("first", ("hosts", "nodes"))
@LAYERS
def test_segment_ends_and_returns(tgen, first, l2, l3):
    """All routes of the segment go, the hosts or the A-D routes first. When it is
    back nobody says that it is the primary: the hosts go to their reporter."""
    leaf = tgen.gears["leaf"]
    nodes = says(V, NEITHER) + says(W, P)
    hosts = report(V, H1) + known(W)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, hosts)
    goes_to(leaf, H1, [W], "the primary", l2, l3)
    # one behind the other: ExaBGP can lose withdrawals it has not sent at a reload
    announce_and_wait(tgen, nodes if first == "hosts" else hosts)
    announce_and_wait(tgen)
    goes_to(leaf, H1, None, "nothing is left", l2, l3)
    shown = leaf.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True)
    assert not shown, "the segment is still there: %s" % json.dumps(shown)
    announce_and_wait(tgen, says(V, NONE), says(W, NONE), hosts)
    goes_to(leaf, H1, [V], "the segment is back", l2, l3)


def vni_ended(leaf, vni):
    "bgpd has the bridge domain of the VNI as one that is not in service."

    def check():
        show = "show bgp l2vpn evpn vni %d json" % vni
        have = leaf.vtysh_cmd(show, isjson=True).get("inKernel")
        return None if have == "False" else have

    expect(check, "the VNI %d has ended" % vni)


def tenant_is(leaf, vni, vrf):
    "The bridge domain of the VNI is in the VRF."

    def check():
        out = leaf.vtysh_cmd("show evpn vni json", isjson=True)
        have = out.get(str(vni), {}).get("tenantVrf")
        return None if have == vrf else "the VNI %d: %s" % (vni, have)

    expect(check, "the VNI %d in %s" % (vni, vrf))


def evis_say(**words):
    """The A-D routes of V, W and X, by VNI (vni100=...) the node that says it is
    the primary there, None for nobody."""
    vnis = tuple(int(name[3:]) for name in words)
    out = [ead_es(node, True, vnis) for node in (V, W, X)]
    for vni, primary in zip(vnis, words.values()):
        for node in (V, W, X):
            out += ead_evi(node, (vni,), P if node == primary else NEITHER)
    return out


@pytest.mark.parametrize("left", (None, X), ids=("nobody", "another"))
def test_vni_of_the_word_ends(tgen, left):
    """Two VNIs of a tenant have the host. The lower one names W and ends: the
    tenant's route goes by what is said of the other one."""
    leaf = tgen.gears["leaf"]
    nodes = evis_say(vni100=W, vni200=left)
    hosts = report(V, H1, vnis=(100, 200)) + known(W, X)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, hosts)
    goes_to(leaf, H1, [W], "the lower VNI", l2=False)
    lab.run(leaf, "ip link set vxlan100 down")
    try:
        vni_ended(leaf, 100)
        goes_to(leaf, H1, [left or V], "the lower VNI has ended", l2=False)
    finally:
        lab.run(leaf, "ip link set vxlan100 up")
    expect(forwarded(leaf, H1, [W]), "the lower VNI is back")


@pytest.mark.parametrize("change", ("in", "out"))
def test_lower_vni_imports_the_host(tgen, change):
    """The VNI 200 names W, of the VNI 100 nobody says that it is open. By a changed
    route target the VNI 100 gets the host too, or lets it go."""
    leaf = tgen.gears["leaf"]
    nodes = evis_say(vni100=None, vni200=W)
    states = [((200,), W), ((100, 200), V)]
    announce_from_nothing(tgen)
    for vnis, node in states if change == "in" else states[::-1]:
        hosts = report(V, H3, vnis=vnis) + known(W, X)
        announce_and_wait(tgen, nodes, hosts)
        goes_to(leaf, H3, [node], "in the VNIs %s" % (vnis,), l2=False)


BD100 = "/frr-services:services/vpls[name='bd100']"


def test_tenant_of_the_word(tgen):
    """The host comes to the VNI 50, which is BLUE's, and to 100 and 200 of RED:
    RED's route goes by the lowest one of its own. Then the VNI 100 is BLUE's too."""
    leaf = tgen.gears["leaf"]
    nodes = evis_say(vni50=V, vni100=W, vni200=X)
    hosts = report(V, H1, vnis=(50, 100, 200)) + known(W, X)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, hosts)
    goes_to(leaf, H1, [W], "the VNI 100 is RED's")

    def move(vrf):
        edit_ok(leaf, "merge", BD100 + "/vrf", {"frr-services:vrf": vrf})
        lab.run(leaf, "ip link set br100 master %s" % vrf)
        tenant_is(leaf, 100, vrf)

    move("BLUE")
    try:
        goes_to(leaf, H1, [X], "the VNI 100 is BLUE's", l2=False)
    finally:
        move("RED")
    expect(forwarded(leaf, H1, [W]), "the VNI 100 is RED's again")


def test_word_of_another_tenant(tgen):
    """Of RED's bridge domains none has the host, but one of BLUE has, by the same
    route targets. What is said there is not about RED: the reporter."""
    leaf = tgen.gears["leaf"]
    nodes = evis_say(vni50=V, vni100=X, vni200=X)
    hosts = report(W, H1, vnis=(50,)) + known(V, X)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, hosts)
    goes_to(leaf, H1, [W], "the reporter", l2=False)


@pytest.mark.parametrize("word", ("P", "B"))
def test_two_address_families(tgen, word):
    """A node of the segment has an IPv6 address, the other one has IPv4. No bit is
    read: with and without it all goes the same way, and nothing is written."""
    leaf, peer = tgen.gears["leaf"], tgen.gears["peer"]

    def six(routes):
        return [dict(each, nexthop="2001:db8:9::3") for each in routes]

    def ways():
        out = [bridged(leaf, host) for host in (H1, H2)]
        return out + [lab.routed(leaf, ip) for host in (H1, H2) for ip in host[1]]

    lab.run(leaf, "ip addr add 2001:db8:9::1/64 dev leaf-eth0 nodad")
    lab.run(peer, "ip addr add 2001:db8:9::3/64 dev peer-eth0 nodad")
    hosts = report(V, H1) + six(report(W, H2))
    watch = None
    try:
        announce_from_nothing(tgen)
        announce_and_wait(tgen, says(V, NONE), six(says(W, NONE)), hosts)
        goes_to(leaf, H1, [V], "nobody says anything", l3=False)
        before = ways()
        watch = KernelWatch(tgen, "fdb", "route")
        bits = six(says(W, ATTRIBUTES[word]))
        announce_and_wait(tgen, says(V, NEITHER), bits, hosts)
        goes_to(leaf, H1, [V], "W says %s" % word, l3=False)
        assert ways() == before
        written = watch.about(H1[0], H2[0], *H1[1], *H2[1])
        assert not written, "a host is written: %s" % written
    finally:
        if watch:
            watch.stop()
        announce(tgen)
        lab.run(leaf, "ip addr del 2001:db8:9::1/64 dev leaf-eth0")
        lab.run(peer, "ip addr del 2001:db8:9::3/64 dev peer-eth0")


@pytest.mark.parametrize("there", (False, True), ids=("nothing", "per-es"))
@LAYERS
def test_setting_changes(tgen, there, l2, l3):
    """V is in the VNI 200, and of the VNI 100 it has no A-D per EVI route, where W
    says that it is the backup. The setting changes while the routes stand. Off: V
    with an A-D per ES route there counts as one that says nothing, and keeps its
    hosts. On, and without that route, it is no way."""
    leaf = tgen.gears["leaf"]
    nodes = [ead_es(V, True, (100, 200) if there else (200,))]
    nodes += ead_evi(V, (200,), NEITHER) + says(W, B)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, report(V, H1), known(W))
    for value in (None, "disable", "enable", "disable", None):
        lab.settings(leaf, ead_evi_receive=value)
        node = V if there and value == "disable" else W
        goes_to(leaf, H1, [node], "ead-evi-receive %s" % value, l2, l3)


@pytest.mark.parametrize("daemon", ("zebra", "bgpd"))
@pytest.mark.parametrize("primary", (V, W), ids=("reporter", "other"))
def test_daemon_restarts(tgen, primary, daemon):
    "The daemon is killed and started, the primary is the reporter or another node."
    leaf = tgen.gears["leaf"]
    nodes = says(V, P if primary == V else NEITHER)
    nodes += says(W, P if primary == W else NEITHER) + says(X, B)
    hosts = report(V, H1) + known(W, X)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, hosts)
    goes_to(leaf, H1, [primary], "before the restart")
    kill_router_daemons(tgen, "leaf", [daemon], save_config=False)
    start_router_daemons(tgen, "leaf", [daemon])
    expect(forwarded(leaf, H1, [primary]), "after the restart of %s" % daemon, 90)
    if primary == V:
        return
    left = says(V, NEITHER) + ead_evi(W, attributes=P) + says(X, B)
    announce_and_wait(tgen, left, hosts)
    goes_to(leaf, H1, [X], "the backup")


@pytest.fixture(name="graceful")
def fixture_graceful(tgen):
    "bgpd and the peer restart gracefully."
    # the leaf keeps no route of the last session that ended
    leaf, peer = announce_from_nothing(tgen), tgen.exabgp
    path = "/frr-bgp:bgp/all-instances/graceful-restart"
    edit_ok(
        leaf,
        "merge",
        path,
        {
            "frr-bgp:graceful-restart": {
                "mode": "restarter",
                "preserve-forwarding-state": True,
            }
        },
    )
    peer.stop()
    peer.manual_eor = True
    peer.start()
    yield
    edit_ok(leaf, "remove", path)
    peer.stop()
    peer.manual_eor = False
    peer.start()


@pytest.mark.parametrize(
    "primary, last",
    ((V, V), (W, W), (W, X)),
    ids=("reporter", "other", "moved"),
)
def test_graceful_restart(
    tgen, request, graceful, primary, last
):  # pylint: disable=W0613
    """bgpd restarts gracefully: zebra keeps the way to the primary, also until the
    End-of-RIB of the peer. Meanwhile the primary may have moved. If it has not, no
    bridged frame leaves its way in the restart."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1) + known(W, X)
    announce_from_nothing(tgen)
    first, second = (P, NEITHER) if primary == V else (NEITHER, P)
    announce_and_wait(tgen, says(V, first), says(W, second), says(X, B), hosts)
    tgen.exabgp.end_of_rib()
    goes_to(leaf, H1, [primary], "before the restart")
    groups = {"nhid %d" % number for number in group_of(leaf, H1, False)}
    assert groups, "H1 has no group"
    watch = KernelWatch(tgen, "fdb")
    request.addfinalizer(watch.stop)
    kill_router_daemons(tgen, "leaf", ["bgpd"], save_config=False)
    goes_to(leaf, H1, [primary], "bgpd is down")
    if last != primary:
        announce(tgen, says(V, NEITHER), says(W, B), says(X, P), hosts)
    start_router_daemons(tgen, "leaf", ["bgpd"])

    def session():
        out = leaf.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
        state = out.get("peers", {}).get(lab.PEER, {})
        return None if state.get("pfxRcd") else json.dumps(state)

    expect(session, "the routes of the peer", 90)
    tgen.exabgp.end_of_rib()
    expect(forwarded(leaf, H1, [last]), "after the restart", 90)
    goes_to(leaf, H1, [last], "after the restart")
    if last != primary:
        return
    left = [
        line
        for line in watch.about(H1[0])
        if line.startswith("Deleted") or not any(g in line for g in groups)
    ]
    assert not left, "the row of H1 has left its way: %s" % left


def test_changed_community_keeps_the_node(tgen):
    """W has one EVI. Another community of its A-D per EVI route changes, twenty
    times: W does not leave the segment, no group and no host is written."""
    leaf = tgen.gears["leaf"]
    hosts = report(V, H1) + report(W, H2)
    plain = [ead_es(V, True, (100,)), ead_es(W, True, (100,))]
    plain += ead_evi(V, (100,))

    def changed(value):
        "The A-D per EVI route of W with an experimental community (RFC 4360)."
        return ead_evi(W, (100,), (bytes([0x80, 0x8D, 0, 0, 0, 0, 0, value]),))

    announce_from_nothing(tgen)
    announce_and_wait(tgen, plain, changed(0), hosts)
    goes_to(leaf, H2, [W], "the reporter", l3=False)
    watch = KernelWatch(tgen, "fdb", "nexthop")
    try:
        groups = [str(number) for number in group_of(leaf, H2, False)]
        assert groups, "H2 has no group"
        for value in range(1, 21):
            announce_and_wait(tgen, plain, changed(value), hosts)
        goes_to(leaf, H2, [W], "the reporter in the end", l3=False)
        written = watch.about(*groups, H1[0], H2[0])
        assert not written, "%d changes: %s" % (len(written), written[:6])
    finally:
        watch.stop()


def test_tenant_without_the_vlan(tgen):
    """The leaf has the tenant and not the bridge domain of the host: it does not
    know what the nodes say of that EVI. The host route goes to the reporter."""
    leaf = tgen.gears["leaf"]
    nodes = [ead_es(V, True), ead_es(W, True)]
    for node, attributes in ((V, NEITHER), (W, P)):
        nodes += ead_evi(node, (200, H9[2]), attributes)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, report(V, H9), known(W))
    goes_to(leaf, H9, [V], "the reporter", l2=False)


@pytest.mark.parametrize(
    "bits, first, second, reason",
    (
        ((NONE, NONE, NONE), None, None, "reporter"),
        ((NEITHER, P, B), W, X, "primary"),
        ((P, P, B), V, X, "lowest-primary"),
        ((NEITHER, NEITHER, B), None, X, "backup"),
    ),
    ids=("nobody", "primary-and-backup", "two-primaries", "backup"),
)
def test_forwarding_shown(tgen, bits, first, second, reason):
    "bgpd shows what each node says of the EVI and which of them it names."
    leaf = tgen.gears["leaf"]
    nodes = [r for node, each in zip((V, W, X), bits) for r in says(node, each)]
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, report(V, H1), known(W, X))
    want = {
        "nodes": {
            node: (each == P, each == B, "none" if each == NONE else "one")
            for node, each in zip((V, W, X), bits)
        },
        "names": (first, second, reason),
    }

    def check():
        out = leaf.vtysh_cmd(
            "show bgp l2vpn evpn es-evi vni 100 json detail", isjson=True
        )
        mine = [e for e in out if e.get("esi") == wire.esi_str(ESI)] or [{}]
        names = mine[0].get("forwarding", {})
        have = {
            "nodes": {
                v["vtep_ip"]: (
                    v.get("primary"),
                    v.get("backup"),
                    v.get("layer2Attributes"),
                )
                for v in mine[0].get("vteps", [])
            },
            "names": (names.get("first"), names.get("second"), names.get("reason")),
        }
        return None if have == want else json.dumps(have)

    topotest.expect_within(check, None, LIMIT, "what bgpd shows")


@pytest.mark.parametrize(
    "bits, node, reason",
    (
        ((NONE, NONE), V, "reporter"),
        ((NEITHER, P), W, "primary"),
        ((NONE, B), W, "backup"),
        ((NONE, NEITHER), W, "only-other"),
    ),
    ids=("reporter", "primary", "backup", "only-other"),
)
def test_reason_shown(tgen, bits, node, reason):
    """zebra shows for a MAC which node its frames go to and why. For the backup
    and the only other node the reporter has withdrawn its A-D per ES route."""
    leaf = tgen.gears["leaf"]
    nodes = says(V, bits[0]) if reason in ("reporter", "primary") else []
    nodes = nodes + says(W, bits[1])
    if reason == "backup":
        nodes = nodes + says(X, NEITHER)
    announce_from_nothing(tgen)
    announce_and_wait(tgen, nodes, report(V, H1), known(W))

    def check():
        show = "show evpn mac vni 100 mac %s json" % H1[0]
        out = leaf.vtysh_cmd(show, isjson=True)
        out = out.get(H1[0], out)
        have = (out.get("forwardingVtep"), out.get("forwardingReason"))
        return None if have == (node, reason) else json.dumps(have)

    topotest.expect_within(check, None, LIMIT, "what zebra shows")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
