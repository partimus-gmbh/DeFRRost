# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The two routers of the suites of this directory and what the tests ask them.

r1 is the graceful restarter, r2 its only neighbor (vrf default, IPv4
unicast and L2VPN EVPN), both a VTEP with a model bgpd: the bridge domains
bd200 and bd300 and the tenant RED with the L3VNI 4001. r2 has:

- hosts in bd200 and bd300 (static entries of a bridge port), their MACs
  are r2's RT-2s;
- blackhole routes in its kernel, which it redistributes: r1's IPv4 unicast
  routes of vrf default;
- the networks RED_KEPT and RED_GONE in RED, its RT-5s, which r1 imports.

r1 waits only for a peer that does not say it restarted itself (RFC 4724
section 4.1). r2's OPEN says so while its own startup window runs. So r2's
default instance starts shut down with a restart time of 2 seconds and
start() enables it, which starts the window again.
"""

import json
import os
import re
import re

import pytest
from lib import topotest
from lib.mgmt_edit import config, edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
R2 = "192.168.1.2"
VNIS = (200, 300)
L3VNI = 4001
RED_KEPT = "10.30.9.0/24"
RED_GONE = "10.30.8.0/24"
# r2's router MAC of RED
RMAC = "00:bb:00:00:40:01"
DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
ALL = "/frr-bgp:bgp/all-instances"
NEIGHBOR = DEFAULT_BGP + "/neighbor[address='%s']" % R2
AFI = {"ipv4": 1, "ipv6": 2, "l2vpn": 3}
SEGMENT_MAC = "44:38:39:ff:ff:01"


def mac_of(vni, host):
    "The MAC of the host with the number host in the bridge domain of vni."
    return "00:aa:%02x:%02x:%02x:%02x" % (vni >> 8, vni & 255, host >> 8, host & 255)


def net_of(number):
    "The IPv4 unicast route number of r2."
    return "10.%d.%d.0/24" % (100 + (number >> 8), number & 255)


class Size:
    "How many MACs a bridge domain and how many unicast routes r2 has."

    def __init__(self, macs, nets):
        self.macs = macs
        self.nets = nets


def build_topo(tgen):
    "r1 and r2 on s1 (vrf default) and on s2 (for a VRF of a test)."
    for name in LO:
        tgen.add_router(name)
    for number in ("s1", "s2"):
        switch = tgen.add_switch(number)
        for name in LO:
            switch.add_link(tgen.gears[name])


def add_vxlan(router, vni):
    "The VXLAN device for vni in the bridge br<vni>."
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_bridge_vni(router, vni, vrf=None):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    add_vxlan(router, vni)


def batch(router, tool, lines):
    "Run the lines as one batch of the iproute2 command tool at router."
    path = os.path.join(router.gearlogdir, "batch")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    router.cmd_raises("%s -batch %s" % (tool, path))


def host_lines(op, vni, hosts):
    return [
        "fdb %s %s dev hosts%d master static" % (op, mac_of(vni, host), vni)
        for host in hosts
    ]


def topology(module, size, build=build_topo):
    "The running topology of build, r2 with the hosts and routes of size."
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build, module)
    tgen.start_topology()
    for name in LO:
        router = tgen.gears[name]
        router.cmd_raises("ip link add RED type vrf table 10")
        router.cmd_raises("ip link set RED up")
        for vni in VNIS:
            add_bridge_vni(router, vni)
        add_bridge_vni(router, L3VNI, vrf="RED")
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2.cmd_raises("ip link set br%d address %s" % (L3VNI, RMAC))
    for vni in VNIS:
        r2.cmd_raises("ip link add hosts%d type dummy" % vni)
        r2.cmd_raises("ip link set hosts%d master br%d" % (vni, vni))
        r2.cmd_raises("ip link set hosts%d up" % vni)
        batch(r2, "bridge", host_lines("add", vni, range(size.macs)))
    if size.nets:
        nets = ["route add blackhole %s" % net_of(n) for n in range(size.nets)]
        batch(r2, "ip", nets)
    for name in LO:
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            # a receive buffer that holds what thousands of rows report
            extra_daemons=[("zebra", "-s 90000000"), ("bgpd", "--model")],
        )
    tgen.start_router()
    return tgen


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def show(router, cmd, daemon=None):
    "router's JSON answer to cmd, a dict."
    out = router.vtysh_cmd(cmd, isjson=True, daemon=daemon)
    assert isinstance(out, dict), "%s: %s answers %r" % (router.name, cmd, out)
    return out


def ip_json(router, cmd):
    "The JSON list of the iproute2 command cmd at router."
    out = router.cmd_raises(cmd)
    got = json.loads(out) if out.strip() else []
    assert isinstance(got, list), "%s: %s answers %r" % (router.name, cmd, out)
    return got


def backends(router, names=("bgpd", "zebra")):
    "A check: the daemons names are connected to router's mgmtd."

    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        missing = [name for name in names if name not in out]
        return None if not missing else "no backend %s: %s" % (missing, out)

    return check


class Log:
    "A daemon's log at a router from the time this is made on."

    def __init__(self, router, daemon):
        self.path = os.path.join(router.gearlogdir, "%s.log" % daemon)
        self.start = os.path.getsize(self.path) if os.path.exists(self.path) else 0

    def text(self):
        if not os.path.exists(self.path):
            return ""
        with open(self.path, errors="replace") as f:
            f.seek(self.start)
            return f.read()

    def has(self, line):
        "A check: the log has line since it was made."

        def check():
            return None if line in self.text() else "no %r in %s" % (line, self.path)

        return check

    def time_of(self, line):
        "The time the log gives its first line with line in it, None without one."
        for got in self.text().splitlines():
            if line in got:
                return " ".join(got.split()[:2])
        return None


#
# the session and what r1's bgpd says
#


def neighbor(router, address, vrf=None):
    words = "vrf %s " % vrf if vrf else ""
    out = show(router, "show bgp %sneighbors %s json" % (words, address))
    return out.get(address, {})


def session_up(tgen, up=True):
    "A check: r2's session to r1 is Established, or not."

    def check():
        state = neighbor(tgen.gears["r2"], "192.168.1.1").get("bgpState")
        return None if (state == "Established") == up else "r2 to r1: %s" % state

    return check


def session_without_r_bit(r1):
    """A check: r1's session to r2 is up with graceful restart negotiated,
    and r2's OPEN carried no Restart State bit."""

    def check():
        out = neighbor(r1, R2)
        if out.get("bgpState") != "Established":
            return "r1 to r2: %s" % out.get("bgpState")
        caps = out.get("neighborCapabilities", {})
        if caps.get("gracefulRestart") != "advertisedAndReceived":
            return "no graceful restart negotiated: %s" % caps.get("gracefulRestart")
        if caps.get("rBitReceived"):
            return "r2's OPEN carries the Restart State bit"
        return None

    return check


def received(r1, evpn, unicast):
    "A check: r1's bgpd has at least these numbers of prefixes of r2."

    def check():
        got = {}
        for name, cmd in (("evpn", "l2vpn evpn"), ("unicast", "ipv4 unicast")):
            out = show(r1, "show bgp %s summary json" % cmd, daemon="bgpd")
            got[name] = out.get("peers", {}).get(R2, {}).get("pfxRcd", 0)
        if got["evpn"] >= evpn and got["unicast"] >= unicast:
            return None
        return "r1 received %s, not %d and %d" % (got, evpn, unicast)

    return check


def paths_of(r1, net, vrf=None):
    "The paths of r1's bgpd for net, a list."
    words = "vrf %s " % vrf if vrf else ""
    out = show(r1, "show bgp %sipv4 unicast %s json" % (words, net), daemon="bgpd")
    got = out.get("paths")
    return got if isinstance(got, list) else []


def is_selected(paths):
    best = [p for p in paths if p.get("bestpath", {}).get("overall")]
    return bool(best) and not any(p.get("selectDefered") for p in paths)


def selected(r1, net, vrf=None):
    "A check: r1's bgpd has selected a path of net."

    def check():
        got = paths_of(r1, net, vrf)
        return None if is_selected(got) else "%s not selected: %s" % (net, got)

    return check


def told(log, vrf, word, *families):
    """A check: bgpd told zebra, which has a record of vrf, that the tables of
    families wait (word "pending") or that they are complete ("complete")."""

    def check():
        text = log.text()
        line = r"Client bgp vrf %s\(\d+\) route update %s for AFI %d,"
        missing = [
            name
            for name in families
            if not re.search(line % (vrf, word, AFI[name]), text)
        ]
        return None if not missing else "%s: not %s: %s" % (vrf, word, missing)

    return check


#
# the Ethernet segment r1 and r2 have a port of
#


def segment(router, on):
    "router has the Ethernet segment 1 on the bond bond1 of br200, or not."
    if not on:
        router.cmd_raises("ip link del bond1")
        router.cmd_raises("ip link del port1")
        return
    router.cmd_raises("ip link add bond1 type bond mode active-backup miimon 100")
    router.cmd_raises("ip link add port1 type dummy")
    router.cmd_raises("ip link set port1 master bond1")
    router.cmd_raises("ip link set bond1 master br200")
    router.cmd_raises("ip link set port1 up")
    router.cmd_raises("ip link set bond1 up")
    lines = [
        "interface bond1",
        "evpn mh es-id 1",
        "evpn mh es-sys-mac %s" % SEGMENT_MAC,
    ]
    config(router, "configure terminal\n" + "\n".join(lines) + "\n")


def segment_shared(r1):
    "A check: r1's bgpd has the segment with r2 at its other end."

    def check():
        out = r1.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True)
        for item in out if isinstance(out, list) else []:
            vteps = [str(vtep.get("vtep_ip")) for vtep in item.get("vteps", [])]
            if LO["r2"] in vteps and "local" in item.get("type", []):
                return None
        return "no segment shared with r2: %s" % out

    return check


#
# what r1's kernel holds of r2
#


def fdb_macs(r1, dev):
    "The MACs of r1's entries on dev toward r2."
    rows = ip_json(r1, "bridge -j fdb show dev %s" % dev)
    return {row.get("mac") for row in rows if row.get("dst") == LO["r2"]}


def tenant_rows(r1):
    "Which of RED's route, router MAC and next hop of r2 r1's kernel has."
    svi = "br%d" % L3VNI
    got = set()
    for row in ip_json(r1, "ip -j route show vrf RED"):
        if row.get("protocol") == "bgp" and row.get("dev") == svi:
            got.add(row["dst"])
    if RMAC in fdb_macs(r1, "vxlan%d" % L3VNI):
        got.add("router MAC")
    for row in ip_json(r1, "ip -j neigh show dev %s" % svi):
        if row.get("dst") == LO["r2"] and row.get("lladdr") == RMAC:
            got.add("next hop")
    return got


def unicast_rows(r1):
    "r2's IPv4 unicast routes in r1's kernel."
    return {
        row["dst"]
        for row in ip_json(r1, "ip -j route show")
        if row.get("protocol") == "bgp"
    }


def r1_holds(r1, size, gone=False, tenant=True):
    """A check: r1's kernel has the hosts and routes of size and RED's rows
    (tenant),
    with gone also those of the first host, route and network that r2
    withdraws during a restart, else none of them."""
    first = 0 if gone else 1

    def check():
        for vni in VNIS:
            want = {mac_of(vni, host) for host in range(first, size.macs)}
            got = fdb_macs(r1, "vxlan%d" % vni) - {"00:00:00:00:00:00"}
            if got != want:
                return "VNI %d: %d MACs, not %d" % (vni, len(got), len(want))
        want = {net_of(n) for n in range(first, size.nets)}
        got = unicast_rows(r1)
        if got != want:
            return "%d unicast routes, not %d" % (len(got), len(want))
        if not tenant:
            return None
        want = {RED_KEPT, "router MAC", "next hop"} | ({RED_GONE} if gone else set())
        got = tenant_rows(r1)
        return None if got == want else "RED: %s, not %s" % (got, want)

    return check


#
# the steps of a test
#


def r2_end_of_rib(r2, send, vrf="default"):
    "r2's instance of vrf sends End-of-RIB (send), or holds it back."
    bgp = "/frr-vrf:vrf[name='%s']/frr-bgp:bgp" % vrf
    if send:
        edit_ok(r2, "remove", bgp + "/graceful-restart/send-end-of-rib")
        return
    gr = {"graceful-restart": {"send-end-of-rib": False}}
    edit_ok(r2, "merge", bgp, {"frr-bgp:bgp": gr})


def r1_mode(r1, where):
    """r1 is a graceful restarter by the mode of all instances ("instances"),
    of its neighbor r2 ("neighbor") or not at all (None)."""
    edits = [
        ("remove", ALL + "/graceful-restart/mode", None),
        ("remove", NEIGHBOR + "/graceful-restart/mode", None),
    ]
    gr = {"graceful-restart": {"mode": "restarter"}}
    if where == "instances":
        edits = [("merge", "/frr-bgp:bgp", {"frr-bgp:bgp": {"all-instances": gr}})]
        edits.append(("remove", NEIGHBOR + "/graceful-restart/mode", None))
    elif where == "neighbor":
        edits = [("remove", ALL + "/graceful-restart/mode", None)]
        bgp = {"neighbor": [dict(gr, address=R2)]}
        edits.append(("merge", DEFAULT_BGP, {"frr-bgp:bgp": bgp}))
    edits_ok(r1, edits)


def start(tgen, size):
    "r2 comes up, its startup window ends, r1's kernel holds what r2 has."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for router in (r1, r2):
        expect(backends(router), "no backends at %s" % router.name, count=90)
    log = Log(r2, "bgpd")
    edit_ok(r2, "remove", DEFAULT_BGP + "/admin-state")
    expect(log.has("VRF default: Startup timer expired"), "r2's startup window")
    expect(session_up(tgen), "no session", count=90)
    expect(r1_holds(r1, size, gone=True), "r1 holds r2's routes", count=120)


def start_bgpd(r1):
    """r1's bgpd starts. Returns when its load of the configuration has ended:
    that opens the waits of its instances."""
    log = Log(r1, "bgpd")
    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "starting bgpd: %s" % error
    expect(backends(r1), "bgpd is no backend again", count=90)
    expect(
        log.has("GR peer_unshut_after_cfg: All peers in VRF default "),
        "bgpd's load of its configuration does not end",
        count=30,
    )
