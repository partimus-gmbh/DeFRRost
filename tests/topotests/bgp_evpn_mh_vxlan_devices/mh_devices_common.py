# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Topology and dataplane of the bgp_evpn_mh_vxlan_devices modules: one all-active
Ethernet segment, whose leaves build their VXLAN devices in different ways.

leaf1, leaf2 and leaf3 are on the underlay segment s1 (10.0.0.0/24, leafN is .N)
and peer with each other. hostbond1 of leaf1 and leaf2 is the segment, leaf1 is
the DF. leaf3 has no segment. hN is single-homed at leafN, hN-eth0 in VNI 100
and hN-eth1 in VNI 200. hm is on the segment with hm-eth0 (leaf1) and hm-eth1
(leaf2), and has both VNIs there as the VLANs 100 and 200. They are no bond: the
frames are counted per member, and hm sends on the member a test names.

- external: the VLAN-aware bridge br0 with vxlan100 and vxlan200, both in
  external mode, each with one VNI in its VNI filter. hostbond1 is a port of br0
  with both VLANs.
- per-vni: the same bridge, and each of the two devices is for its one VNI.
- tagged: the bridges br100 and br200 without VLANs, each with a device for its
  VNI and with the sub-interface of hostbond1 for its VLAN. hostbond1 is in none.
"""

import functools
import json
import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_mh_df"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn import evpn_zebra_es  # noqa: E402
from lib.topogen import Topogen, get_topogen  # noqa: E402

from irb_edge_common import expect, stop_checked  # noqa: E402
from mh_df_common import role  # noqa: E402

LEAVES = ("leaf1", "leaf2", "leaf3")
ES_LEAVES = ("leaf1", "leaf2")
VNIS = (100, 200)
ESI = "03:44:38:39:ff:ff:01:00:00:01"
ES_IF = "hostbond1"
DF = "leaf1"
HM_MEMBER = {"leaf1": "hm-eth0", "leaf2": "hm-eth1"}


def vtep(leaf):
    return "10.0.0.%s" % leaf[len("leaf") :]


def device(vni):
    "The VXLAN device that has vni unless a test moves it."
    return "vxlan%d" % vni


#
# topology
#


def _host_ports(vni):
    "The number of the hosts' interface in vni, and of the leaves' port to it."
    return VNIS.index(vni), VNIS.index(vni) + 1


def _topology(tgen):
    switch = tgen.add_switch("s1")
    for leaf in LEAVES:
        tgen.add_router(leaf)
        switch.add_link(tgen.gears[leaf], nodeif="%s-eth0" % leaf)
    tgen.add_host("hm", "10.1.0.50/24", "via 10.1.0.254")
    for leaf, member in HM_MEMBER.items():
        tgen.add_link(tgen.gears[leaf], tgen.gears["hm"], "%s-seg" % leaf, member)
    for leaf in LEAVES:
        host = "h" + leaf[len("leaf") :]
        tgen.add_host(host, "10.1.0.%s/24" % host[1:], "via 10.1.0.254")
        for vni in VNIS:
            number, port = _host_ports(vni)
            tgen.add_link(
                tgen.gears[leaf],
                tgen.gears[host],
                "%s-eth%d" % (leaf, port),
                "%s-eth%d" % (host, number),
            )


#
# dataplane
#


def _add_bridge(leaf, name, vlans):
    leaf.cmd_raises(
        "ip link add %s type bridge stp_state 0 vlan_filtering %d mcast_snooping 0"
        % (name, vlans)
    )
    leaf.cmd_raises("ip link set %s addrgenmode none up" % name)


def _add_port(leaf, port, bridge):
    leaf.cmd_raises("ip link set %s master %s addrgenmode none" % (port, bridge))
    leaf.cmd_raises("ip link set %s up" % port)


def _add_access(leaf, port, vlan):
    _add_port(leaf, port, "br0")
    leaf.cmd_raises("bridge vlan del vid 1 dev %s" % port)
    leaf.cmd_raises("bridge vlan add vid %d dev %s pvid untagged" % (vlan, port))


def add_external(leaf, dev):
    "A VXLAN device in external mode with an empty VNI filter, in br0."
    leaf.cmd_raises(
        "ip link add %s type vxlan dstport 4789 local %s nolearning external vnifilter"
        % (dev, vtep(leaf.name))
    )
    _add_port(leaf, dev, "br0")
    leaf.cmd_raises("bridge link set dev %s vlan_tunnel on learning off" % dev)
    leaf.cmd_raises("bridge vlan del vid 1 dev %s" % dev)


def give_vni(leaf, dev, vni):
    "The VNI and its VLAN are on the external device dev."
    leaf.cmd_raises("bridge vni add dev %s vni %d" % (dev, vni))
    leaf.cmd_raises("bridge vlan add vid %d dev %s" % (vni, dev))
    leaf.cmd_raises("bridge vlan add vid %d dev %s tunnel_info id %d" % (vni, dev, vni))


def take_vni(leaf, dev, vni):
    leaf.cmd_raises("bridge vlan del vid %d dev %s tunnel_info id %d" % (vni, dev, vni))
    leaf.cmd_raises("bridge vlan del vid %d dev %s" % (vni, dev))
    leaf.cmd_raises("bridge vni del dev %s vni %d" % (dev, vni))


def add_per_vni(leaf, vni, bridge):
    leaf.cmd_raises(
        "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
        % (device(vni), vni, vtep(leaf.name))
    )
    _add_port(leaf, device(vni), bridge)
    leaf.cmd_raises("bridge link set dev %s learning off" % device(vni))
    if bridge == "br0":
        leaf.cmd_raises("bridge vlan del vid 1 dev %s" % device(vni))
        leaf.cmd_raises(
            "bridge vlan add vid %d dev %s pvid untagged" % (vni, device(vni))
        )


def _add_devices(leaf, form):
    for vni in VNIS:
        if form == "external":
            add_external(leaf, device(vni))
            give_vni(leaf, device(vni), vni)
        else:
            add_per_vni(leaf, vni, "br0" if form == "per-vni" else "br%d" % vni)


def _add_segment_ports(leaf, form):
    if form != "tagged":
        _add_port(leaf, ES_IF, "br0")
        leaf.cmd_raises("bridge vlan del vid 1 dev %s" % ES_IF)
        for vni in VNIS:
            leaf.cmd_raises("bridge vlan add vid %d dev %s" % (vni, ES_IF))
        return
    for vni in VNIS:
        tagged = "%s.%d" % (ES_IF, vni)
        leaf.cmd_raises(
            "ip link add link %s name %s type vlan id %d" % (ES_IF, tagged, vni)
        )
        _add_port(leaf, tagged, "br%d" % vni)


def build(leaf, form):
    "The bridges of leaf, with their devices and ports, in this form."
    if form == "tagged":
        for vni in VNIS:
            _add_bridge(leaf, "br%d" % vni, 0)
    else:
        _add_bridge(leaf, "br0", 1)
    _add_devices(leaf, form)
    if leaf.name in ES_LEAVES:
        _add_segment_ports(leaf, form)
    for vni in VNIS:
        port = "%s-eth%d" % (leaf.name, _host_ports(vni)[1])
        if form == "tagged":
            _add_port(leaf, port, "br%d" % vni)
        else:
            _add_access(leaf, port, vni)


def clear(leaf):
    "Take away what build() made. The bond of the segment stays."
    there = [link["ifname"] for link in json.loads(leaf.cmd_raises("ip -j link show"))]
    names = ["br0"]
    for vni in VNIS:
        names += [device(vni), "%s.%d" % (ES_IF, vni), "br%d" % vni]
    for name in names:
        if name in there:
            leaf.cmd_raises("ip link del %s" % name)


def _add_bond(leaf):
    member = "%s-seg" % leaf.name
    leaf.cmd_raises("ip link add %s type bond mode active-backup miimon 100" % ES_IF)
    leaf.cmd_raises("ip link set %s down" % member)
    leaf.cmd_raises("ip link set %s master %s" % (member, ES_IF))
    leaf.cmd_raises("ip link set %s up" % member)
    leaf.cmd_raises("ip link set %s up" % ES_IF)


def start(mod, form):
    "Start the topology with every leaf in this form, and the daemons."
    tgen = Topogen(_topology, mod.__name__)
    tgen.start_topology()
    for name in LEAVES:
        leaf = tgen.gears[name]
        if name in ES_LEAVES:
            _add_bond(leaf)
        build(leaf, form)
        leaf.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    hm = tgen.gears["hm"]
    for member in HM_MEMBER.values():
        hm.cmd_raises("ip link set %s up" % member)
        for vni in VNIS:
            hm.cmd_raises(
                "ip link add link %s name %s.%d type vlan id %d"
                % (member, member, vni, vni)
            )
            hm.cmd_raises("ip link set %s.%d up" % (member, vni))
    tgen.start_router()


def stop():
    stop_checked(get_topogen())


def running():
    """The topology. The tests are independent: one that fails does not stop
    the ones after it, a daemon that is gone fails them all."""
    tgen = get_topogen()
    for name in LEAVES:
        err = tgen.gears[name].check_router_running()
        assert not err, err
    return tgen


#
# control plane
#


def _flood_of(leaf, dev, vni):
    fdb = json.loads(leaf.cmd_raises("bridge -j fdb show dev %s" % dev))
    return sorted(
        e["dst"]
        for e in fdb
        if e.get("mac") == "00:00:00:00:00:00"
        and e.get("src_vni", vni) == vni
        and e.get("dst")
    )


def _check_floods(tgen, vnis, moved):
    for name in LEAVES:
        others = sorted(vtep(leaf) for leaf in LEAVES if leaf != name)
        for vni in vnis:
            dev = moved.get((name, vni), device(vni))
            flood = _flood_of(tgen.gears[name], dev, vni)
            if flood != others:
                return "%s: %s floods VNI %d to %s" % (name, dev, vni, flood)
    return None


def _check_roles(tgen):
    for name in ES_LEAVES:
        es = evpn_zebra_es(tgen.gears[name], ESI)
        want = "df" if name == DF else "nonDF"
        peers = [vtep(leaf) for leaf in ES_LEAVES if leaf != name]
        got = [v.get("vtep") for v in es.get("vteps", [])]
        if "operUp" not in es.get("flags", []) or role(es) != want or got != peers:
            return "%s is to be %s with the peers %s: %s" % (name, want, peers, es)
    return None


def flooding(tgen, vnis=VNIS, moved=None):
    "Every leaf floods to the others, see converged()."
    expect(_check_floods, tgen, vnis, moved or {}, count=60)


def converged(tgen, vnis=VNIS, moved=None):
    """Every leaf floods to the others, the segment has its forwarder. moved has
    the device of a (leaf, VNI) that is not on its usual one."""
    flooding(tgen, vnis, moved)
    expect(_check_roles, tgen, count=60)


def bum_filter(leaf):
    "What zebra says of the segment's filters: the state and the reason."
    found = evpn_zebra_es(leaf, ESI).get("bumFilter", {})
    return found.get("state"), found.get("reason")


def filter_is(leaf, want):
    topotest.expect_within(
        functools.partial(bum_filter, leaf),
        want,
        60,
        "%s: the state of the segment's filters" % leaf.name,
    )
