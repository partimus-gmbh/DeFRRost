#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A fabric of three leaves for the suites that fail one part of a leaf and
count what hosts lose.

r1, r2 and r3 are on one underlay network with an EVPN session each. The
tenant red has the L3VNI 4001 on all three. r1 and r2 have the bridge
domain bd100 (VNI 100) with the same gateway address and MAC. r3 has it
without an address and reaches the hosts of bd100 by their host routes.

  hm  in bd100, on r1 and r2, an Ethernet segment (hostbond1)
  hv  in bd100, a port of r1 and a port of r2 without a segment: a host
      that moves
  h1  in bd100, on r1
  h3  in red, on r3
  c1  a BGP neighbor of r1 in red with PREFIX
  hb  on r1, in the VRF blue, which has no BGP neighbor and imports red

hm and hv have a bond that sends through one member at a time, and nothing
announces a change of the member: the tests decide when a host speaks. r1
is a graceful restarter. Its neighbors 10.0.0.4 in the default VRF and
10.11.0.9 in red are not there, the tests enable them for a restart with
one neighbor down.
"""

import json
import os
import sys

from lib import topotest
from lib.common_config import check_router_status
from lib.evpn_segment import add_segment_bridge
from lib.mgmt_edit import config_loads_ok, edit_ok, vrf_xpath
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
ECHO_SENDER = os.path.join(CWD, "../bgp_evpn_irb_mh/echo_sender.py")

FAMILIES = ("ipv4", "ipv6")
GATEWAY_MAC = "00:00:5e:00:53:01"
GATEWAY = {"ipv4": "10.1.0.1", "ipv6": "fd00:1::1"}
LENGTH = {"ipv4": 24, "ipv6": 64}
PREFIX = {"ipv4": "10.101.0.0/24", "ipv6": "fd00:101::/64"}
C1 = {"ipv4": "10.101.0.1", "ipv6": "fd00:101::1"}
HM = {"ipv4": "10.1.0.50", "ipv6": "fd00:1::50"}
# a second address of hm, unknown until a test uses it
HM_NEW = {"ipv4": "10.1.0.51", "ipv6": "fd00:1::51"}
HV = {"ipv4": "10.1.0.60", "ipv6": "fd00:1::60"}
H1 = {"ipv4": "10.1.0.11", "ipv6": "fd00:1::11"}
HB = {"ipv4": "10.50.0.5", "ipv6": "fd00:50::5"}
HB_GATEWAY = {"ipv4": "10.50.0.1", "ipv6": "fd00:50::1"}
H3_GATEWAY = {"ipv4": "10.3.0.1", "ipv6": "fd00:3::1"}
H3 = {"ipv4": "10.3.0.3", "ipv6": "fd00:3::3"}
MAC = {"hm": "02:00:00:00:01:50", "hv": "02:00:00:00:01:60"}
# what h3 sends from: the leaf picks a next hop by source and destination
SOURCES = {
    "ipv4": ["10.3.0.%d" % n for n in range(3, 35)],
    "ipv6": ["fd00:3::%x" % n for n in range(3, 35)],
}
VTEP = {"r1": "10.255.0.1", "r2": "10.255.0.2", "r3": "10.255.0.3"}
ESI = "03:02:00:00:00:00:01:00:00:01"
# the neighbors of r1 that are not there
AWAY = {"default": "10.0.0.4", "red": "10.11.0.9"}
# the VRFs with BGP, of the leaves whose bgpd the tests start again
INSTANCES = {
    "r1": {"default", "red", "blue"},
    "r2": {"default", "red"},
    "r3": {"default", "red"},
}
# r1's select-defer-time
DEFER = 40


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], nodeif=name + "-eth0")
    tgen.add_router("c1")
    tgen.add_link(tgen.gears["r1"], tgen.gears["c1"], "r1-c1", "c1-eth0")
    for host in ("hm", "hv"):
        address = {"hm": HM, "hv": HV}[host]["ipv4"]
        tgen.add_host(host, address + "/24", "via " + GATEWAY["ipv4"])
        for leaf in ("r1", "r2"):
            tgen.add_link(
                tgen.gears[leaf],
                tgen.gears[host],
                "%s-%s" % (leaf, host),
                "%s-%s" % (host, leaf),
            )
    for leaf, host, address, gateway in (
        ("r1", "h1", H1, GATEWAY),
        ("r1", "hb", HB, HB_GATEWAY),
        ("r3", "h3", H3, H3_GATEWAY),
    ):
        tgen.add_host(host, address["ipv4"] + "/24", "via " + gateway["ipv4"])
        tgen.add_link(
            tgen.gears[leaf], tgen.gears[host], "%s-%s" % (leaf, host), "eth0"
        )


def run_all(node, lines):
    for line in lines.strip().splitlines():
        node.cmd_raises(line.strip())


def add_bridge(leaf, vni, vrf):
    run_all(
        leaf,
        """
        ip link add br{0} type bridge
        ip link set br{0} master {1}
        ip link add vxlan{0} type vxlan id {0} dstport 4789 local {2} nolearning
        ip link set vxlan{0} master br{0} addrgenmode none
        bridge link set dev vxlan{0} learning off
        """.format(
            vni, vrf, VTEP[leaf.name]
        ),
    )


def leaf_devices(leaf):
    run_all(
        leaf,
        """
        sysctl -w net.ipv4.ip_forward=1
        sysctl -w net.ipv6.conf.all.forwarding=1
        ip link add red type vrf table 100
        ip link set red up
        """,
    )
    for vni in (4001, 100):
        if vni == 100:
            add_segment_bridge(leaf, vni, VTEP[leaf.name], "red", mac=GATEWAY_MAC)
            continue
        add_bridge(leaf, vni, "red")
        run_all(leaf, "ip link set br{0} up\nip link set vxlan{0} up".format(vni))
    if leaf.name == "r3":
        run_all(
            leaf,
            """
            ip link set r3-h3 master red
            """,
        )
        return
    run_all(
        leaf,
        """
        ip addr add {v4}/24 dev br100
        ip -6 addr add {v6}/64 dev br100 nodad
        ip link add hostbond1 type bond mode active-backup miimon 100
        ip link set {name}-hm down
        ip link set {name}-hm master hostbond1
        ip link set {name}-hm up
        ip link set hostbond1 master vb100
        ip link set hostbond1 up
        ip link set {name}-hv master vb100
        """.format(
            v4=GATEWAY["ipv4"], v6=GATEWAY["ipv6"], name=leaf.name
        ),
    )
    if leaf.name == "r1":
        run_all(
            leaf,
            """
            ip link set r1-h1 master vb100
            ip link set r1-c1 master red
            ip link add blue type vrf table 200
            ip link set blue up
            ip link set r1-hb master blue
            """,
        )


def bond_host(host, address):
    "One active member, no announcement when it changes."
    name = host.name
    run_all(
        host,
        """
        ip addr flush dev {name}-r1
        ip link add bond0 type bond mode active-backup miimon 100 all_slaves_active 1 num_grat_arp 0
        ip link set bond0 address {mac}
        ip link set {name}-r1 down
        ip link set {name}-r1 master bond0
        ip link set {name}-r2 down
        ip link set {name}-r2 master bond0
        ip link set {name}-r1 up
        ip link set {name}-r2 up
        ip link set bond0 up
        """.format(
            name=name, mac=MAC[name]
        ),
    )
    plain_host(host, "bond0", address, GATEWAY)


def plain_host(host, port, address, gateway):
    run_all(
        host,
        """
        ip addr replace {0}/24 dev {2}
        ip -6 addr add {1}/64 dev {2} nodad
        ip route replace default via {3}
        ip -6 route replace default via {4}
        """.format(
            address["ipv4"], address["ipv6"], port, gateway["ipv4"], gateway["ipv6"]
        ),
    )


def start(name):
    tgen = Topogen(build_topo, name)
    tgen.start_topology()
    gears = tgen.gears
    for leaf in ("r1", "r2", "r3"):
        leaf_devices(gears[leaf])
    bond_host(gears["hm"], HM)
    bond_host(gears["hv"], HV)
    plain_host(gears["h1"], "eth0", H1, GATEWAY)
    plain_host(gears["h3"], "eth0", H3, H3_GATEWAY)
    for family in FAMILIES:
        for address in SOURCES[family][1:]:
            flag, nodad = ("-6", "nodad") if family == "ipv6" else ("-4", "")
            gears["h3"].cmd_raises(
                "ip %s addr add %s/%d dev eth0 %s"
                % (flag, address, LENGTH[family], nodad)
            )
    plain_host(gears["hb"], "eth0", HB, HB_GATEWAY)
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    # the way back to blue
    run_all(
        gears["r1"],
        "ip route add 10.50.0.0/24 dev r1-hb table 100\n"
        "ip -6 route add fd00:50::/64 dev r1-hb table 100",
    )
    for router in tgen.routers().values():
        config_loads_ok(router)
    run_all(
        gears["c1"],
        "ip route add default via 10.11.0.1\nip -6 route add default via fd00:11::1",
    )
    # the neighbors of r1 have not restarted themselves
    for name in ("r2", "r3", "c1"):
        startup_ends(gears[name])
    return tgen


#
# what is there
#


def poll(func, wanted, what, count=60, wait=1):
    _, got = topotest.run_and_expect(func, wanted, count=count, wait=wait)
    assert got == wanted, "%s: %s, not %s" % (what, got, wanted)


def show(router, command):
    try:
        return json.loads(router.vtysh_cmd("show %s json" % command))
    except ValueError:
        return {}


def kernel(node, command):
    "The rows of an ip or bridge command."
    code, out, _ = node.net.cmd_status(command, warn=False)
    try:
        return json.loads(out) if code == 0 and out.strip() else []
    except ValueError:
        return []


def startup_ends(router):
    """The window in which router says that it restarts begins again, with the
    restart-time of its frr.conf, and ends."""
    path = os.path.join(router.gearlogdir, "bgpd.log")
    router.vtysh_cmd("debug bgp graceful-restart")
    admin_state(router, "disable")
    begins = os.path.getsize(path)
    admin_state(router, "enable")

    def ended():
        with open(path, encoding="utf-8", errors="replace") as log:
            log.seek(begins)
            return "VRF default: Startup timer expired" in log.read()

    poll(ended, True, "%s: the end of its startup window" % router.name)


def admin_state(router, value):
    entry = {"name": "default", "frr-bgp:bgp": {"admin-state": value}}
    edit_ok(router, "merge", vrf_xpath("default"), {"frr-vrf:vrf": [entry]})


def restarting(router, vrf, address):
    """Whether the neighbor said in its last OPEN that it restarts, None without
    a session. router waits for the End-of-RIB of no neighbor that says so."""
    text = "" if vrf == "default" else "vrf %s " % vrf
    entry = show(router, "bgp %sneighbors %s" % (text, address)).get(address, {})
    if entry.get("bgpState") != "Established":
        return None
    return bool(entry.get("neighborCapabilities", {}).get("rBitReceived"))


def kernel_route(node, vrf, prefix):
    "The next hops of prefix in the kernel's table of vrf, sorted."
    flag = "-6" if ":" in prefix else "-4"
    for row in kernel(node, "ip %s -j route show vrf %s %s" % (flag, vrf, prefix)):
        hops = row.get("nexthops", [row])
        return sorted(
            hop.get("gateway") or hop.get("via", {}).get("host") or hop.get("dev")
            for hop in hops
        )
    return []


def host_prefix(address):
    return "%s/%d" % (address, 128 if ":" in address else 32)


def vtep_of(gateway):
    "A VTEP of an IPv6 route is an IPv4-mapped address."
    return gateway.rsplit(":", 1)[-1] if gateway else gateway


def host_vteps(leaf, address):
    "The VTEPs to which leaf sends what goes to address, by its kernel."
    prefix = address if ":" in address else host_prefix(address)
    return sorted(vtep_of(hop) for hop in kernel_route(leaf, "red", prefix))


def advertised(observer, address):
    "The next hops of the MAC/IP routes of address at observer, sorted."
    return announced(observer, "macip", "[%s]" % address)


def announced(observer, kind, text):
    "The next hops of the routes of a kind with text in their prefix, sorted."
    hops = set()
    for routes in show(observer, "bgp l2vpn evpn route type " + kind).values():
        if not isinstance(routes, dict):
            continue
        for prefix, route in routes.items():
            if text not in prefix or not isinstance(route, dict):
                continue
            for path in route.get("paths", []):
                for each in path if isinstance(path, list) else [path]:
                    hops.update(
                        hop["ip"] for hop in each.get("nexthops", []) if hop.get("ip")
                    )
    return sorted(hops)


def segment_leaves(leaf):
    "The leaves whose Ethernet A-D per segment route leaf has."
    return announced(leaf, "ead", "[4294967295]:[%s]" % ESI)


def ping(node, target, source=None, count=1):
    "How many of count requests were answered."
    out = node.run(
        "ping -n -c %d -i 0.2 -W 1 %s %s"
        % (count, "-I " + source if source else "", target)
    )
    for word in out.split(","):
        if "received" in word:
            return int(word.split()[0])
    return 0


def pings(node, target):
    return ping(node, target) == 1


def flows_answered(node, target, family):
    "The sources of h3 that get an answer from target."
    return [source for source in SOURCES[family] if ping(node, target, source)]


class Stream:
    "Ten echo requests a second from node to target, and which were lost."

    def __init__(self, node, target, seconds):
        self.what = "%s to %s" % (node.name, target)
        self.seconds = seconds
        self.process = node.popen(
            [sys.executable, ECHO_SENDER, target, str(seconds)],
        )

    def lost(self, behind=0):
        """How many requests had no reply, of how many. Of the lost ones only those
        sent later than behind seconds after the first."""
        out, err = self.process.communicate(timeout=self.seconds + 30)
        assert self.process.returncode == 0, "%s: %s" % (self.what, err)
        out = out.decode() if isinstance(out, bytes) else out
        result = json.loads(out)
        late = [number for number in result["lost"] if number > behind * 10]
        return len(late), result["sent"]


#
# what a test changes
#


def sends_through(host, leaf):
    host.cmd_raises(
        "ip link set bond0 type bond active_slave %s-%s" % (host.name, leaf)
    )


def speaks_through(host, leaf, addresses):
    "host sends through its member at leaf, and speaks with each address."
    sends_through(host, leaf)
    for address in addresses:
        family = "ipv6" if ":" in address else "ipv4"
        poll(
            lambda: ping(host, GATEWAY[family], address) == 1,
            True,
            "%s: an answer of the gateway to %s" % (host.name, address),
        )


def neighbor_away(r1, vrf, there):
    "The neighbor of r1 in vrf that never answers is configured, or is not."
    entry = {
        "address": AWAY[vrf],
        "admin-state": "enable" if there else "disable",
    }
    edit_ok(
        r1,
        "merge",
        vrf_xpath(vrf),
        {"frr-vrf:vrf": [{"name": vrf, "frr-bgp:bgp": {"neighbor": [entry]}}]},
    )


def customer(tgen, there):
    "c1 has its sessions to r1, or shuts them."
    state = "enable" if there else "disable"
    peers = [
        {"address": address, "admin-state": state}
        for address in ("10.11.0.1", "fd00:11::1")
    ]
    edit_ok(
        tgen.gears["c1"],
        "merge",
        vrf_xpath("default"),
        {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": {"neighbor": peers}}]},
    )


def restart(router, daemon):
    "daemon is killed and starts again at once."
    kill(router, daemon)
    begin(router, daemon)


def kill(router, daemon):
    router.net.killRouterDaemons([daemon])


def begin(router, daemon):
    """daemon starts. bgpd takes what mgmtd holds and nothing of frr.conf: a load
    of that would disable the neighbors again that a test has enabled. But the
    end of a load opens the waits of bgpd's instances, so it gets one of a debug
    when it has its instances."""
    held = daemon != "bgpd"
    error = router.net.startRouterDaemons([daemon], replay_config=held)
    assert not error, "%s: starting %s: %s" % (router.name, daemon, error)
    if held:
        return
    poll(
        lambda: INSTANCES[router.name] <= set(show(router, "bgp vrfs").get("vrfs", {})),
        True,
        "%s: whether bgpd has the instances of mgmtd" % router.name,
    )
    path = os.path.join(router.gearlogdir, "debugs.conf")
    with open(path, "w") as f:
        f.write("debug bgp graceful-restart\n")
    router.cmd_raises("vtysh -f %s" % path)


def fabric_is_whole(tgen, segment=True):
    """Every daemon runs, every host is known, every path of a test works. hm
    has no link without segment, and no leaf has a segment."""
    gears = tgen.gears
    check_router_status(tgen)
    for leaf in ("r1", "r2"):
        gears[leaf].cmd_raises(
            "ip link set %s-hm %s" % (leaf, "up" if segment else "down")
        )
    poll(
        lambda: segment_leaves(gears["r3"]),
        sorted([VTEP["r1"], VTEP["r2"]]) if segment else [],
        "r3: the leaves of the segment",
        count=90,
    )
    for vrf in AWAY:
        neighbor_away(gears["r1"], vrf, False)
    if segment:
        speaks_through(gears["hm"], "r2", HM.values())
        speaks_through(gears["hm"], "r1", HM.values())
    speaks_through(gears["hv"], "r2", HV.values())
    for family in FAMILIES:
        pings(gears["h1"], GATEWAY[family])
        leaves = {HV[family]: [VTEP["r2"]]}
        if segment:
            leaves[HM[family]] = sorted([VTEP["r1"], VTEP["r2"]])
        for address in leaves:
            poll(
                lambda: host_vteps(gears["r3"], address),
                leaves[address],
                "r3: the leaves of %s in the kernel" % address,
                count=120,
            )
        ways = [
            ("h3", C1[family]),
            ("hb", C1[family]),
            ("h3", HV[family]),
            ("h1", HV[family]),
        ]
        if segment:
            ways.append(("h3", HM[family]))
        for node, target in ways:
            poll(
                lambda: pings(gears[node], target),
                True,
                "%s: an answer of %s" % (node, target),
            )
