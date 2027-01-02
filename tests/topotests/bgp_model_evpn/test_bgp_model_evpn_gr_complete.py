#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A graceful restart of a model bgpd (r1: zebra, mgmtd, bgpd --model) that
holds EVPN state in zebra, while its EVPN peer's End-of-RIB comes late or
in time.

r1's vrf default has the IP-VRF in dc with the L3VNI 4000 (vxlan4000 in
br4000) and the bridge domain bd200 (br200, pure L2). The tenant RED (VRF
RED, L3VNI 4001) has an IP-VRF and a BGP instance without peers. r1's
session to r2 carries EVPN only.

r2 is a VTEP with a model bgpd: the IP-VRFs of vrf default (L3VNI
4000) and RED (L3VNI 4001), two RT-5s of each (KEPT and GONE), and bd200
with the MACs MAC_KEPT and MAC_GONE on a port of br200. So r1 holds:

- r2's RT-5s imported into the default VRF (br4000) and into RED (br4001),
  installed in the kernel;
- r2 as a remote VTEP of VNI 200 and r2's MACs on vxlan200.

While r1's bgpd is down, r2 drops the GONE RT-5s and MAC_GONE. From the
restart until r1's EVPN wait ends, what r1's kernel holds of r2 stays as it
was, without a gap: a monitor of the kernel's routes and one of the
bridge's entries count deletes from before the stop to the end. After the
wait, what r2 no longer sends is gone. The wait ends by r2's End-of-RIB
held back and sent late, by r1's timer without it, or by an End-of-RIB at
once.

r1 waits only for a peer that does not say it restarted itself (RFC 4724
section 4.1): r2 sets the Restart State bit in its OPEN while its own
startup window (its restart time from the start of its instance) runs. So
r2's default instance starts shut down with a restart time of
R2_RESTART_TIME, the test enables it, which starts the window again with
that time, and r1 is restarted only after the window is over. After each
restart r1 shows that r2's OPEN carried no Restart State bit.

r1 becomes a graceful restarter only after its session to r2 is up and
r2's window is over: the change of mode resets the session in r1's own
startup window, after the selection deferral of that window is over, and
no wait opens for r2's routes any more.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys
import time

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, VRF_LIST
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from services_lib import with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
TOP = "/frr-bgp:bgp"
GR = TOP + "/all-instances/graceful-restart"
# r2's default instance
R2_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
# r2's RT-5s by the VRF they are imported into at r1
KEPT = {"default": "10.20.9.0/24", "RED": "10.30.9.0/24"}
GONE = {"default": "10.20.8.0/24", "RED": "10.30.8.0/24"}
MAC_KEPT = "00:aa:00:00:02:01"
MAC_GONE = "00:aa:00:00:02:02"
# the remote VTEP's entry of a VNI on its VXLAN device
VTEP_MAC = "00:00:00:00:00:00"
# How long r1's EVPN wait lasts without r2's End-of-RIB. The checks during
# the wait must be done before it ends, also on a runner that stalls.
SELECT_DEFER = 60
# How long the checks watch r1 inside its EVPN wait
WAIT_SEEN = 20
# r2's restart time (gr_complete/r2/frr.conf): the length of its startup
# window, in which its OPEN carries the Restart State bit
R2_RESTART_TIME = 2

BGP = {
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

SERVICES = {
    VRF_LIST: [
        {
            "name": "default",
            "type": "shared",
            "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 4000}}]},
        },
        {
            "name": "RED",
            "type": "tenant",
            "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 4001}}]},
            "frr-bgp:bgp": {
                "address-family": {
                    "ipv4-unicast": {"network": [{"prefix": "10.10.7.0/24"}]}
                }
            },
        },
    ],
    MODULE: {
        "domain": [
            {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
        ],
        "vpls": [{"name": "bd200", "domain": [{"name": "dc", "evpn": {"vni": 200}}]}],
    },
}


def add_bridge_vni(router, vni, vrf=None):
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
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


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
    for router in (r1, r2):
        add_bridge_vni(router, 4000)
        add_bridge_vni(router, 200)
    r2.cmd_raises("ip link add RED type vrf table 10")
    r2.cmd_raises("ip link set RED up")
    for router in (r1, r2):
        add_bridge_vni(router, 4001, vrf="RED")
    # r2's MACs of bd200 behind a port of br200
    r2.cmd_raises("ip link add hosts type dummy")
    r2.cmd_raises("ip link set hosts master br200")
    r2.cmd_raises("ip link set hosts up")
    for mac in (MAC_KEPT, MAC_GONE):
        r2.cmd_raises("bridge fdb add %s dev hosts master static" % mac)
    # the monitors' sentinels: a bridge zebra has no VNI for, a table
    # zebra does not read
    r1.cmd_raises("ip link add brmon type bridge")
    r1.cmd_raises("ip link add dmon type dummy")
    r1.cmd_raises("ip link set dmon master brmon")
    r1.cmd_raises("ip link set brmon up")
    r1.cmd_raises("ip link set dmon up")
    r1.load_frr_config(
        os.path.join(CWD, "gr_complete/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    r2.load_frr_config(
        os.path.join(CWD, "gr_complete/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def show(router, cmd):
    "router's JSON answer to cmd, a dict."
    out = router.vtysh_cmd(cmd, isjson=True)
    assert isinstance(out, dict), "%s: %s answers %r" % (router.name, cmd, out)
    return out


def ip_json(router, cmd):
    "The JSON list of the iproute2 command cmd at router."
    out = router.cmd_raises(cmd)
    got = json.loads(out) if out.strip() else []
    assert isinstance(got, list), "%s: %s answers %r" % (router.name, cmd, out)
    return got


def check_session(tgen):
    out = show(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json")
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def session_down(tgen):
    out = show(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json")
    if "192.168.1.1" not in out:
        return "r2 shows no neighbor r1: %s" % out
    state = out["192.168.1.1"].get("bgpState")
    return None if state != "Established" else "r2 to r1 still Established"


def check_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out and "zebra" in out else "backends: %s" % out


def r2_startup_over(r2):
    """A check: r2's default instance ended its startup window, so its
    OPEN no longer carries the Restart State bit (bgpd logs the end with
    debug bgp graceful-restart, it shows it nowhere else)."""

    def check():
        log = r2.run("cat %s/bgpd.log" % r2.gearlogdir)
        if "VRF default: Startup timer expired" in log:
            return None
        return "r2's startup window still runs"

    return check


def r1_session_without_r_bit(r1):
    """A check: r1's session to r2 is up with graceful restart negotiated.
    The answer says so when r2's OPEN carried the Restart State bit."""

    def check():
        out = show(r1, "show bgp neighbors 192.168.1.2 json").get("192.168.1.2", {})
        if out.get("bgpState") != "Established":
            return "r1 to r2: %s" % out.get("bgpState")
        caps = out.get("neighborCapabilities", {})
        if caps.get("gracefulRestart") != "advertisedAndReceived":
            return "no graceful restart negotiated: %s" % caps.get("gracefulRestart")
        if caps.get("rBitReceived"):
            return "r2's OPEN carries the Restart State bit"
        return None

    return check


#
# what r1's kernel holds of r2
#

# the kernel table and the L3 SVI of each VRF an RT-5 of r2 is imported into
VRFS = {"default": ("", "br4000"), "RED": ("vrf RED ", "br4001")}


def kernel_route(r1, vrf, net):
    "r1's kernel route of net in vrf by BGP via r2 on the VRF's SVI, or None."
    table, svi = VRFS[vrf]
    for route in ip_json(r1, "ip -j route show %s%s" % (table, net)):
        if route.get("protocol") != "bgp":
            continue
        if route.get("gateway") == LO["r2"] and route.get("dev") == svi:
            return route
    return None


def fdb_entry(r1, mac):
    "r1's entry of mac on vxlan200 toward r2, or None."
    for entry in ip_json(r1, "bridge -j fdb show dev vxlan200"):
        if entry.get("mac") == mac and entry.get("dst") == LO["r2"]:
            return entry
    return None


def r1_holds(r1, nets, macs, present=True):
    """A check: r1's kernel has the route of each of nets (KEPT, GONE) in
    every VRF of VRFS and each of macs on vxlan200 toward r2, or none of
    them."""

    def check():
        wrong = []
        for net in nets:
            for vrf in VRFS:
                if (kernel_route(r1, vrf, net[vrf]) is not None) != present:
                    wrong.append("%s in %s" % (net[vrf], vrf))
        for mac in macs:
            if (fdb_entry(r1, mac) is not None) != present:
                wrong.append(mac)
        if not wrong:
            return None
        return "r1 %s: %s" % ("lacks" if present else "still has", wrong)

    return check


class Monitor:
    """An iproute2 monitor at r1 from start() to stop(): the lines it
    printed. It reports a sentinel change before it counts as started."""

    def __init__(self, tgen, router, cmd, tag, sentinel_add, sentinel_del, mark):
        self.net = tgen.net[router]
        self.path = os.path.join(tgen.logdir, router, "monitor-%s.log" % tag)
        self.cmd = cmd
        self.add = sentinel_add
        self.delete = sentinel_del
        self.mark = mark
        self.proc = None

    def _seen(self):
        with open(self.path) as f:
            if any(self.mark in line for line in f):
                return True
        self.net.cmd(self.delete)
        self.net.cmd(self.add)
        return False

    def start(self):
        pid = self.net.cmd(
            "stdbuf -oL timeout 900 %s > %s 2>&1 & echo $!" % (self.cmd, self.path)
        ).strip()
        for _ in range(100):
            self.proc = self.net.claim_process(pid, "timeout")
            if self.proc is not None:
                break
            time.sleep(0.05)
        assert self.proc is not None, "%s did not start" % self.cmd
        ok, _ = topotest.run_and_expect(self._seen, True, count=30, wait=0.5)
        self.net.cmd(self.delete)
        assert ok, "%s did not start: %s" % (self.cmd, self.path)

    def lines(self):
        with open(self.path) as f:
            return f.read().splitlines()

    def stop(self):
        if self.proc is not None:
            self.proc.stop()
            self.proc.close()
            self.proc = None
        return self.lines()


def monitors(tgen):
    "The monitors of r1's kernel routes and bridge entries."
    routes = Monitor(
        tgen,
        "r1",
        "ip monitor route",
        "route",
        "ip route add 192.0.2.99/32 dev lo table 99",
        "ip route del 192.0.2.99/32 dev lo table 99",
        "192.0.2.99",
    )
    fdb = Monitor(
        tgen,
        "r1",
        "bridge monitor fdb",
        "fdb",
        "bridge fdb add 02:00:00:00:ff:01 dev dmon master static",
        "bridge fdb del 02:00:00:00:ff:01 dev dmon master static",
        "02:00:00:00:ff:01",
    )
    return routes, fdb


def deletes(lines, *words):
    "The lines that report a delete and hold each of words."
    return [
        line
        for line in lines
        if line.startswith("Deleted") and all(word in line for word in words)
    ]


def route_gaps(lines, net, reinstalled):
    """The deletes of r1's kernel route of net in lines. With reinstalled,
    only those that no later add of net via r2 by BGP follows."""
    seen = []
    for line in lines:
        if line.startswith("Deleted") and (net + " ") in line:
            seen.append(line)
        elif (
            reinstalled
            and line.startswith(net + " ")
            and "via %s " % LO["r2"] in line
            and "proto bgp" in line
        ):
            seen = []
    return seen


def no_gap(route_lines, fdb_lines, reinstalled=False):
    """The routes of KEPT, r2's VTEP entry and MAC_KEPT were never
    deleted: a list of the deletes seen. With reinstalled, a delete of a
    route of KEPT counts only if the route was not added again after it."""
    seen = []
    for net in KEPT.values():
        seen += route_gaps(route_lines, net, reinstalled)
    seen += deletes(fdb_lines, VTEP_MAC, "vxlan200")
    seen += deletes(fdb_lines, MAC_KEPT)
    return seen


def selected_in(r1, vrf, net):
    """A check: r1's instance of vrf has r2's path of net imported from
    EVPN, valid and selected, and no selection of it is waiting."""
    cmd = "show bgp %sipv4 unicast %s json" % (
        "" if vrf == "default" else "vrf %s " % vrf,
        net,
    )

    def check():
        out = show(r1, cmd)
        paths = out.get("paths")
        if not isinstance(paths, list):
            return "%s %s: no paths: %s" % (vrf, net, out)
        best = [
            p for p in paths if p.get("valid") and p.get("bestpath", {}).get("overall")
        ]
        if best and not any(p.get("selectDefered") for p in paths):
            return None
        return "%s %s not selected: %s" % (vrf, net, paths)

    return check


def r1_received(r1):
    """A check: r1's EVPN table has r2's RT-5s of KEPT and r2's MAC_KEPT
    route again."""

    def check():
        out = show(r1, "show bgp l2vpn evpn json")
        text = json.dumps(out)
        missing = [
            what
            for what in ["[%s]" % net.split("/")[0] for net in KEPT.values()]
            + ["[%s]" % MAC_KEPT]
            if what not in text
        ]
        return None if not missing else "r1's EVPN table lacks %s" % missing

    return check


def r2_end_of_rib(r2, send):
    "r2's default instance sends End-of-RIB (send), or holds it back."
    leaf = R2_BGP + "/graceful-restart/send-end-of-rib"
    if send:
        edit_ok(r2, "remove", leaf)
        return
    gr = {"graceful-restart": {"send-end-of-rib": False}}
    edit_ok(r2, "merge", R2_BGP, {"frr-bgp:bgp": gr})


def r2_networks(r2, nets, on):
    "r2 originates the RT-5s of nets (KEPT, GONE), or not."
    for vrf, net in nets.items():
        bgp = "/frr-vrf:vrf[name='%s']/frr-bgp:bgp" % vrf
        if not on:
            edit_ok(
                r2,
                "remove",
                bgp + "/address-family/ipv4-unicast/network[prefix='%s']" % net,
            )
            continue
        networks = {"ipv4-unicast": {"network": [{"prefix": net}]}}
        edit_ok(r2, "merge", bgp, {"frr-bgp:bgp": {"address-family": networks}})


def observe_wait(tgen, routes, fdb):
    """For WAIT_SEEN seconds from now, within r1's EVPN wait: r1's kernel
    holds everything of r2 and no monitor reported a delete of it."""
    r1 = tgen.gears["r1"]
    holds = r1_holds(r1, (KEPT, GONE), (MAC_KEPT, MAC_GONE, VTEP_MAC))
    until = time.time() + WAIT_SEEN
    while True:
        result = holds()
        assert result is None, "during the wait: %s" % result
        seen = no_gap(routes.lines(), fdb.lines())
        for net in GONE.values():
            seen += deletes(routes.lines(), net + " ")
        seen += deletes(fdb.lines(), MAC_GONE)
        assert not seen, "deleted during the wait: %s" % seen
        if time.time() >= until:
            return
        time.sleep(1)


def restart_r1(tgen, end):
    """r1's bgpd stopped; r2 drops GONE and MAC_GONE; r1's bgpd started
    again. r1's EVPN wait ends by end: "late" (r2's End-of-RIB held back,
    then sent), "timer" (none) or "at once". The monitors run from before
    the stop: r1 keeps r2's VTEP and MAC_KEPT without a delete, KEPT
    without a delete too, or with "at once" each delete of it followed by
    its add, and where the wait is held open, everything of r2 during it.
    After the wait, GONE and MAC_GONE are gone and KEPT is installed."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(r2_startup_over(r2), "r2 says it restarted itself", count=30)
    if end != "at once":
        r2_end_of_rib(r2, False)
    routes, fdb = monitors(tgen)
    routes.start()
    fdb.start()
    try:
        r1.net.killRouterDaemons(["bgpd"])
        expect(lambda: session_down(tgen), "the session stays with bgpd stopped")
        r2_networks(r2, GONE, False)
        r2.cmd_raises("bridge fdb del %s dev hosts master static" % MAC_GONE)
        error = r1.net.startRouterDaemons(["bgpd"])
        assert not error, "starting bgpd: %s" % error
        expect(lambda: check_backend(r1), "bgpd is no backend again", count=90)
        expect(lambda: check_session(tgen), "no session after the restart", count=90)
        expect(r1_session_without_r_bit(r1), "r1 is to wait for r2", count=10)
        if end != "at once":
            expect(r1_received(r1), "r2's routes at r1 after the restart", count=30)
            observe_wait(tgen, routes, fdb)
        if end == "late":
            # sending End-of-RIB again sends the one held back
            r2_end_of_rib(r2, True)
        for vrf in VRFS:
            expect(
                selected_in(r1, vrf, KEPT[vrf]),
                "r2's RT-5 in %s not selected after the wait" % vrf,
                count=SELECT_DEFER + 60,
            )
        expect(
            r1_holds(r1, (GONE,), (MAC_GONE,), present=False),
            "what r2 no longer sends after the wait",
            count=SELECT_DEFER + 60,
        )
        result = r1_holds(r1, (KEPT,), (MAC_KEPT, VTEP_MAC))()
        assert result is None, "after the wait: %s" % result
    finally:
        route_lines = routes.stop()
        fdb_lines = fdb.stop()
        if end == "timer":
            r2_end_of_rib(r2, True)
    seen = no_gap(route_lines, fdb_lines, reinstalled=end == "at once")
    assert not seen, "deleted across the restart: %s" % seen


def r2_sends_all(tgen):
    """r2 sends GONE and MAC_GONE again and r1 holds everything of r2 in
    its kernel."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_networks(r2, GONE, True)
    r2.cmd("bridge fdb del %s dev hosts master static" % MAC_GONE)
    r2.cmd_raises("bridge fdb add %s dev hosts master static" % MAC_GONE)
    expect(
        r1_holds(r1, (KEPT, GONE), (MAC_KEPT, MAC_GONE, VTEP_MAC)),
        "r1 holds r2's routes and MACs",
        count=90,
    )


def r1_sessions(r1):
    "How often r1's session to r2 came up, while it is up; else None."
    out = show(r1, "show bgp neighbors 192.168.1.2 json").get("192.168.1.2", {})
    if out.get("bgpState") != "Established":
        return None
    return out.get("connectionsEstablished", 0)


def r1_session_again(r1, before):
    """A check: r1's session to r2 came up again after it came up before
    times, and r2's OPEN carried no Restart State bit."""
    up = r1_session_without_r_bit(r1)

    def check():
        if (r1_sessions(r1) or 0) <= before:
            return "r1's session to r2 did not come up again"
        return up()

    return check


def test_start(tgen):
    """r1 with default's and RED's IP-VRF, its session to r2 up, becomes a
    graceful restarter whose EVPN wait lasts SELECT_DEFER without
    End-of-RIB. The change resets the session, and r1 selects r2's RT-5s
    in both VRFs at once and holds them, r2's VTEP and MACs."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(lambda: check_backend(r1), "no backends", count=90)
    expect(lambda: check_backend(r2), "no backends at r2", count=90)
    # starts r2's startup window again, with R2_RESTART_TIME
    edit_ok(r2, "remove", R2_BGP + "/admin-state")
    edits_ok(r1, with_base(SERVICES, {"frr-bgp:bgp": BGP}))
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(
        lambda: None if r1_sessions(r1) else "r1 to r2 is not up", "no session at r1"
    )
    expect(r2_startup_over(r2), "r2 says it restarted itself", count=30)
    before = r1_sessions(r1)
    assert before, "r1's session to r2 went down"
    edit_ok(
        r1,
        "merge",
        TOP,
        {
            "frr-bgp:bgp": {
                "all-instances": {
                    "graceful-restart": {
                        "mode": "restarter",
                        "select-defer-time": SELECT_DEFER,
                    }
                }
            }
        },
    )
    expect(r1_session_again(r1, before), "r1's session after the change", count=30)
    for vrf in VRFS:
        expect(
            selected_in(r1, vrf, KEPT[vrf]),
            "r2's RT-5 in %s not selected after the change" % vrf,
            count=30,
        )
    r2_sends_all(tgen)


def test_evpn_end_of_rib_late(tgen):
    """r2 holds its End-of-RIB back and sends it late: during the wait r1's
    kernel keeps everything of r2, after it what r2 no longer sends is
    gone."""
    restart_r1(tgen, "late")


def test_evpn_wait_ends_by_timer(tgen):
    """r2 sends no End-of-RIB, so r1's EVPN wait ends by its timer: no gap
    either, and what r2 no longer sends is gone after it."""
    r2_sends_all(tgen)
    restart_r1(tgen, "timer")


def test_evpn_end_of_rib_at_once(tgen):
    """r2 sends its End-of-RIB at once: r2's VTEP and MAC_KEPT stay without
    a delete, KEPT is installed at the end and what r2 no longer sends is
    gone. The wait ends at the End-of-RIB and does not wait for next hops
    zebra has not resolved yet, so an RT-5 whose next hop resolves after it
    is imported late and its kernel route may be deleted and added again."""
    r2_sends_all(tgen)
    restart_r1(tgen, "at once")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
