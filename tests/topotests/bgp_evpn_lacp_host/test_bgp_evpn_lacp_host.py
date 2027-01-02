#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

r"""
A host with an LACP bond to two leaves uses both links, each broadcast reaches it
once, and none of its own comes back to it.

     h1       hm       h2      h3        VNI 100 on all leaves, one VXLAN device each
      |      /  \       |       |         hm: 802.3ad over a link to leaf1 and to leaf2,
      |     /    \      |       |         both are the Ethernet segment es1, and leaf1 is
     leaf1        leaf2       leaf3      the designated forwarder by its preference
       |            |           |
       +------------+-----------+        10.0.0.0/24, iBGP between all three

Each case counts numbered frames on each link of the hosts, and each frame is a flow
of its own. All cases run with both links, with one of them, and with both again.
"""

import json
import os
import subprocess
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn import evpn_zebra_es
from lib.evpn_segment import segment_ok, type3
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAVES = ("leaf1", "leaf2", "leaf3")
VTEP = {"leaf1": "10.100.0.1", "leaf2": "10.100.0.2", "leaf3": "10.100.0.3"}
# the preference of the leaves on the segment
SEGMENT = {"leaf1": 200, "leaf2": 100}
SYSTEM = "02:00:00:00:0e:01"
ESI = type3(SYSTEM, 1)
LACP = "mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4"

MAC = {
    "h1": "02:00:00:00:00:11",
    "h2": "02:00:00:00:00:12",
    "h3": "02:00:00:00:00:13",
    "hm": "02:00:00:00:00:1f",
}
# the leaf of each host with one link
AT = {"h1": "leaf1", "h2": "leaf2", "h3": "leaf3"}
# the link of the bond to each leaf
MEMBER = {"leaf1": "hm-eth0", "leaf2": "hm-eth1"}
BROADCAST = "ff:ff:ff:ff:ff:ff"
FRAMES = 200

# which links of the host are up, in the order in which it is so
WAYS = {
    "both": ("leaf1", "leaf2"),
    "leaf2-alone": ("leaf2",),
    "leaf1-alone": ("leaf1",),
    "both-again": ("leaf1", "leaf2"),
}


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for leaf in LEAVES:
        tgen.add_router(leaf)
        switch.add_link(tgen.gears[leaf], nodeif=leaf + "-eth0")
    for host in MAC:
        tgen.add_router(host)
    for leaf, member in MEMBER.items():
        tgen.add_link(tgen.gears[leaf], tgen.gears["hm"], leaf + "-eth1", member)
    for host, leaf in AT.items():
        tgen.add_link(
            tgen.gears[leaf], tgen.gears[host], leaf + "-eth2", host + "-eth0"
        )


def leaf_dataplane(leaf):
    net = get_topogen().net[leaf]
    ports = [leaf + "-eth2"]
    commands = [
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1 vlan_default_pvid 0",
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % VTEP[leaf],
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on neigh_suppress on learning off",
        "bridge vlan add dev vxlan0 vid 10",
        "bridge vlan add dev vxlan0 vid 10 tunnel_info id 100",
    ]
    if leaf in SEGMENT:
        port = leaf + "-eth1"
        ports.append("es1")
        commands += [
            "ip link set %s down" % port,
            # the host has to see one partner
            "ip link add es1 address %s type bond %s ad_actor_system %s"
            % (SYSTEM, LACP, SYSTEM),
            "ip link set %s master es1" % port,
        ]
    for port in ports:
        commands += [
            "ip link set %s master br0 addrgenmode none" % port,
            "bridge vlan add vid 10 pvid untagged dev %s" % port,
            "ip link set %s up" % port,
        ]
    for command in commands + ["ip link set br0 up", "ip link set vxlan0 up"]:
        net.cmd_raises(command)


def host_dataplane(host):
    net = get_topogen().net[host]
    if host != "hm":
        net.cmd_raises("ip link set %s-eth0 address %s" % (host, MAC[host]))
        return
    net.cmd_raises("ip link add bond0 address %s type bond %s" % (MAC[host], LACP))
    for member in MEMBER.values():
        net.cmd_raises("ip link set %s down" % member)
        net.cmd_raises("ip link set %s master bond0" % member)
    net.cmd_raises("ip link set bond0 up")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for host in MAC:
        host_dataplane(host)
    for leaf in LEAVES:
        leaf_dataplane(leaf)
        tgen.gears[leaf].load_frr_config(
            os.path.join(CWD, leaf, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    for leaf in LEAVES:
        config_loads_ok(tgen.gears[leaf])
    for leaf, preference in SEGMENT.items():
        segment_ok(tgen.gears[leaf], "es1", ESI, preference=preference)


def teardown_module(_mod):
    get_topogen().stop_topology()


def expect(check, *args):
    _, found = topotest.run_and_expect(partial(check, *args), None, count=60, wait=1)
    assert found is None, found


#
# the state
#


def bonded(up):
    "None if the host has the links to the leaves in up in one LACP group, and no other."
    net = get_topogen().net["hm"]

    def value(link, name):
        return net.cmd("cat /sys/class/net/%s/%s" % (link, name)).strip()

    partner, ports = value("bond0", "bonding/ad_partner_mac"), 0
    group = value("bond0", "bonding/ad_aggregator")
    for leaf, member in MEMBER.items():
        its = value(member, "bonding_slave/ad_aggregator_id")
        state = int(value(member, "bonding_slave/ad_partner_oper_port_state") or 0)
        # the partner is in sync, collects and distributes
        passes = state & 0x38 == 0x38 and value(member, "operstate") == "up"
        if (leaf in up) != (its == group and passes):
            return "%s is in group %s of %s, partner 0x%x" % (member, its, group, state)
        ports += leaf in up
    if partner != SYSTEM or value("bond0", "bonding/ad_num_ports") != str(ports):
        return "partner %s, %s links" % (
            partner,
            value("bond0", "bonding/ad_num_ports"),
        )
    return None


def segment(up):
    """None if each leaf has the ones in up as the others of the segment. Of those the
    first forwards, and its filters are in the kernel."""
    for leaf in LEAVES:
        es = evpn_zebra_es(get_topogen().gears[leaf], ESI)
        flags = es.get("flags", [])
        peers = sorted(v["vtep"] for v in es.get("vteps", []))
        if peers != [VTEP[other] for other in up if other != leaf]:
            return "%s: peers %s" % (leaf, peers)
        if leaf not in up:
            continue
        if "operUp" not in flags or ("nonDF" in flags) != (leaf != up[0]):
            return "%s: %s" % (leaf, flags)
        if es.get("bumFilter", {}).get("state") != "enforced":
            return "%s: %s" % (leaf, es.get("bumFilter"))
    return None


def known():
    "None if each leaf has the MAC of each host. A leaf of the segment calls hm its own."
    for leaf in LEAVES:
        out = (
            get_topogen()
            .gears[leaf]
            .vtysh_cmd("show evpn mac vni 100 json", isjson=True)
        )
        macs = (out or {}).get("macs", {})
        for host, mac in MAC.items():
            row = macs.get(mac, {})
            local = leaf in SEGMENT if host == "hm" else leaf == AT[host]
            if row.get("type") != ("local" if local else "remote"):
                return "%s: %s is %s" % (leaf, host, row)
            if host == "hm" and not local and row.get("remoteEs") != ESI:
                return "%s: %s is %s" % (leaf, host, row)
    return None


def speak():
    "Each host says something that all leaves hear, hm on both links."
    for host in MAC:
        get_topogen().net[host].cmd(saying(host, BROADCAST, "speak", 32))


def settled(up):
    found = bonded(up)
    if found:
        return found
    speak()
    return segment(up) or known()


@pytest.fixture(scope="module", params=list(WAYS))
def up(request):
    "The leaves that the host has a link to."
    leaves = WAYS[request.param]
    for leaf in SEGMENT:
        state = "up" if leaf in leaves else "down"
        get_topogen().net[leaf].cmd_raises("ip link set %s-eth1 %s" % (leaf, state))
    expect(settled, leaves)
    return leaves


#
# the frames
#


def device(host):
    return "bond0" if host == "hm" else host + "-eth0"


def links(host):
    return list(MEMBER.values()) if host == "hm" else [host + "-eth0"]


def saying(host, destination, tag, count):
    return "python3 %s/frames.py say %s %s %s %s %d" % (
        CWD,
        device(host),
        MAC[host],
        destination,
        tag,
        count,
    )


def heard(source, destination, what):
    """Each host's count of the frames that source has sent: {host: {link: {number:
    copies}}}, of the bond also what it has given to the host."""
    tag = "_%s-%s_" % (source, what)
    ears = {}
    for host in MAC:
        listens = links(host) + (["bond0"] if host == "hm" else [])
        ears[host] = (
            get_topogen()
            .net[host]
            .popen(
                ["python3", os.path.join(CWD, "frames.py"), "hear", tag] + listens,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
        )
    try:
        for host, ear in ears.items():
            assert ear.stdout.readline().strip() == "ready", host
        node = get_topogen().net[source]
        node.cmd_raises(saying(source, destination, tag, FRAMES))
        topotest.sleep(1, "the last frames arrive")
    finally:
        out = {host: ear.communicate(timeout=30)[0] for host, ear in ears.items()}
    return {host: json.loads(text) for host, text in out.items()}


def copies(got):
    "How many frames came how often: {copies: frames} over the links in got."
    out = {}
    for number in range(FRAMES):
        count = sum(row.get(str(number), 0) for row in got)
        out[count] = out.get(count, 0) + 1
    return out


def check_once(got, host):
    on = {link: got[host][link] for link in links(host)}
    assert copies(on.values()) == {1: FRAMES}, "%s: %s" % (
        host,
        {link: len(row) for link, row in on.items()},
    )
    if host == "hm":
        assert copies([got[host]["bond0"]]) == {1: FRAMES}, "the bond dropped some"


def check_none(got, host):
    assert not any(got[host].values()), "%s: %s" % (host, got[host])


#
# the cases
#


@pytest.mark.parametrize("source", list(AT))
def test_a_broadcast_reaches_the_host_once(up, source):
    """From a host at each leaf of the segment and at a leaf beside it: each host has
    each frame once."""
    got = heard(source, BROADCAST, "broadcast")
    check_none(got, source)
    for host in set(MAC) - {source}:
        check_once(got, host)


def test_its_own_broadcast_does_not_come_back(up):
    "It goes out on every link that is up, and each other host has it once."
    before = sent()
    got = heard("hm", BROADCAST, "broadcast")
    check_none(got, "hm")
    for host in AT:
        check_once(got, host)
    check_spread(sent(before), up)


@pytest.mark.parametrize("host", list(AT))
def test_the_host_sends_on_all_links(up, host):
    "Its flows to one host are spread over the links that are up, none is lost."
    before = sent()
    got = heard("hm", MAC[host], "to-" + host)
    check_once(got, host)
    check_spread(sent(before), up)


@pytest.mark.parametrize("source", list(AT))
def test_the_host_is_reached_on_all_links(up, source):
    """A leaf without the segment spreads the flows over the leaves that have it. One
    that has the host at a port of its own takes that."""
    got = heard(source, MAC["hm"], "to-hm")
    check_once(got, "hm")
    came = {leaf: len(got["hm"][member]) for leaf, member in MEMBER.items()}
    check_spread(came, (AT[source],) if AT[source] in up else up)


def sent(before=None):
    "The frames the host has sent on each link, since before."
    now = {}
    for leaf, member in MEMBER.items():
        path = "/sys/class/net/%s/statistics/tx_packets" % member
        now[leaf] = int(get_topogen().net["hm"].cmd_raises("cat " + path))
    return {leaf: now[leaf] - before[leaf] for leaf in now} if before else now


def check_spread(count, up):
    "A quarter at least on each link that has a share, next to nothing on the others."
    for leaf, frames in count.items():
        if leaf in up:
            assert frames >= FRAMES / 4, count
        else:
            # LACP speaks beside the frames
            assert frames < 10, count


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
