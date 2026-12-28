#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The ends of the EVPN wait of a graceful restarter that bring no End-of-RIB.

r1 is a model bgpd (zebra, mgmtd, bgpd --model) with an EVPN domain whose
EVPN instance is the default instance. The tenant RED (VRF RED, L3VNI
4001) has an IP-VRF and a BGP instance of its own, a graceful restarter
with the neighbor r2 in RED. So RED's IPv4 unicast table holds imports of
EVPN routes: after a restart of bgpd it selects its deferred paths only
once the EVPN wait of the EVPN instance has ended.

r2 is a model bgpd without EVPN: its default instance is a neighbor of
r1's default instance (IPv4 unicast only, the network NET_DEFAULT), its
instance of RED one of r1's RED (the network NET_RED). r2 holds back the
End-of-RIB of an instance where the test needs to order the ends of the
waits, and sends it when the test says.

r1's default instance has a second neighbor for L2VPN EVPN alone, whose
address nobody has: it owes its End-of-RIB for good. Both are clients of the
route reflector r1: zebra kept nothing for an instance that was a helper, and
the tables of a node that only passes routes on wait all the same.

Each test restarts r1's bgpd with its default instance a shut down helper.
RED's own selection deferral opens and r2's NET_RED is deferred. The
default instance is enabled and becomes a restarter while its startup
window runs: behind that commit its L2VPN EVPN table waits for the neighbor
that is absent. RED's deferral ends (r2's End-of-RIB): RED waits for the
EVPN wait. That one ends by one of:

- the default instance's last family ends its deferral: IPv4 has ended,
  and the absent neighbor loses L2VPN EVPN;
- the default instance's startup window ends. That ends no wait that has
  opened, but one that is still to come: here a load of the configuration
  runs, and the wait would open behind it;
- the default instance changes from restarter to helper;
- the one neighbor of the default instance that is a restarter changes to
  helper.

RED selects r2's NET_RED then. Where the L2VPN EVPN family ended its
deferral, bgpd also tells zebra that the routes of the EVPN table are
complete. Without a neighbor for L2VPN EVPN no EVPN route can come in the
restart, and RED selects NET_RED with its own End-of-RIB.

r1 waits only for a peer that does not say it restarted itself (RFC 4724
section 4.1): r2's instances start shut down with a restart time of 2
seconds, the test enables them, and r1 restarts only after their startup
windows are over.

The tests run in order and each starts from the state the one before left.
"""

import contextlib
import os
import subprocess
import sys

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
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
NET_DEFAULT = "10.20.9.0/24"
NET_RED = "10.30.9.0/24"
# r1's neighbor in its default instance and in RED
PEER_DEFAULT = "192.168.1.2"
PEER_RED = "192.168.2.2"
# r1's neighbor for L2VPN EVPN in its default instance: nobody has the address
PEER_ABSENT = "192.168.1.9"
# The selection deferral of r1's instances: longer than a test, so that
# only End-of-RIB ends a deferral that opened.
SELECT_DEFER = 300
# The startup window of r1's default instance in the test that waits for
# its end: it starts when the test enables the instance.
STARTUP_SHORT = 5
# bgpd's line when RED's own deferral has ended in front of the EVPN wait
SKIPPED = (
    "VRF RED: Skipped BGP deferred path selection for IPv4 Unicast"
    " until the EVPN wait ends"
)
# r1's logs from before the restart of the test of the last family on
LAST_FAMILY_LOGS = {}


def l3vpn_bgp(vrf):
    "The path of the BGP instance of the vrf entry vrf."
    return "/frr-vrf:vrf[name='%s']/frr-bgp:bgp" % vrf


R1_DEFAULT = l3vpn_bgp("default")
R1_NEIGHBOR = R1_DEFAULT + "/neighbor[address='%s']" % PEER_DEFAULT
R1_ABSENT = R1_DEFAULT + "/neighbor[address='%s']" % PEER_ABSENT

# the BGP of vrf default
DEFAULT_BGP = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": LO["r1"],
        "admin-state": "disable",
        "graceful-restart": {"select-defer-time": SELECT_DEFER},
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "enable"},
                "l2vpn-evpn": {"admin-state": "disable"},
            },
        },
        "neighbor": [
            {
                "address": PEER_DEFAULT,
                "remote-as": 65000,
                "admin-state": "disable",
                "address-family": {"ipv4-unicast": {"route-reflector-client": True}},
            },
            {
                "address": PEER_ABSENT,
                "remote-as": 65000,
                "address-family": {
                    "ipv4-unicast": {"admin-state": "disable"},
                    "l2vpn-evpn": {
                        "admin-state": "enable",
                        "route-reflector-client": True,
                    },
                },
            },
        ],
    }
}
SERVICES = {
    VRF_LIST: [
        {
            "name": "default",
            "type": "underlay",
        },
        {
            "name": "RED",
            "type": "tenant",
            "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 4001}}]},
            "frr-bgp:bgp": {
                "router-id": LO["r1"],
                "graceful-restart": {
                    "mode": "restarter",
                    "select-defer-time": SELECT_DEFER,
                },
                "neighbor-defaults": {
                    "timers": {"connect-retry": 1},
                    "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
                },
                "neighbor": [{"address": PEER_RED, "remote-as": 65000}],
            },
        },
    ],
    MODULE: {
        "domain": [
            {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
        ]
    },
}


def build_topo(tgen):
    "r1 and r2 on s1 (default) and on s2 (RED)."
    for name in ("r1", "r2"):
        tgen.add_router(name)
    for switch in ("s1", "s2"):
        sw = tgen.add_switch(switch)
        for name in ("r1", "r2"):
            sw.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for router in (r1, r2):
        router.cmd_raises("ip link add RED type vrf table 10")
        router.cmd_raises("ip link set RED up")
        router.cmd_raises("ip link set %s-eth1 master RED" % router.name)
    # RED's L3VNI: a traditional VXLAN device in a bridge of its own in RED
    r1.cmd_raises("ip link add br4001 type bridge")
    r1.cmd_raises("ip link set br4001 master RED")
    r1.cmd_raises(
        "ip link add vxlan4001 type vxlan id 4001 dstport 4789 local %s nolearning"
        % LO["r1"]
    )
    r1.cmd_raises("ip link set vxlan4001 master br4001 addrgenmode none")
    r1.cmd_raises("ip link set br4001 up")
    r1.cmd_raises("ip link set vxlan4001 up")
    for router in (r1, r2):
        router.load_frr_config(
            os.path.join(CWD, "gr_evpn_wait/%s/frr.conf" % router.name),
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


def vrf_word(vrf):
    "The words of vrf in a show command."
    return "" if vrf == "default" else "vrf %s " % vrf


def check_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out and "zebra" in out else "backends: %s" % out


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


def session(router, vrf, address):
    "The state of router's session to address in vrf."
    cmd = "show bgp %sneighbors %s json" % (vrf_word(vrf), address)
    return show(router, cmd).get(address, {}).get("bgpState")


def session_without_r_bit(r1, vrf, address):
    """A check: r1's session to address in vrf is up with graceful restart
    negotiated, and the neighbor's OPEN carried no Restart State bit."""

    def check():
        cmd = "show bgp %sneighbors %s json" % (vrf_word(vrf), address)
        out = show(r1, cmd).get(address, {})
        if out.get("bgpState") != "Established":
            return "r1 to %s in %s: %s" % (address, vrf, out.get("bgpState"))
        caps = out.get("neighborCapabilities", {})
        if caps.get("gracefulRestart") != "advertisedAndReceived":
            return "no graceful restart negotiated: %s" % caps.get("gracefulRestart")
        if caps.get("rBitReceived"):
            return "%s's OPEN carries the Restart State bit" % address
        return None

    return check


def paths(r1, vrf, net):
    "r1's paths of net in vrf, a list."
    cmd = "show bgp %sipv4 unicast %s json" % (vrf_word(vrf), net)
    got = show(r1, cmd).get("paths")
    return got if isinstance(got, list) else []


def deferred_in(r1, vrf, net):
    "A check: r1's instance of vrf has a path of net and defers its selection."

    def check():
        got = paths(r1, vrf, net)
        if got and any(p.get("selectDefered") for p in got):
            return None
        return "%s %s not deferred: %s" % (vrf, net, got)

    return check


def selected_in(r1, vrf, net):
    """A check: r1's instance of vrf has r2's path of net valid and
    selected, and no selection of it is waiting."""

    def check():
        got = paths(r1, vrf, net)
        best = [
            p for p in got if p.get("valid") and p.get("bestpath", {}).get("overall")
        ]
        if best and not any(p.get("selectDefered") for p in got):
            return None
        return "%s %s not selected: %s" % (vrf, net, got)

    return check


def r2_end_of_rib(r2, vrf, send):
    "r2's instance of vrf sends End-of-RIB (send), or holds it back."
    leaf = l3vpn_bgp(vrf) + "/graceful-restart/send-end-of-rib"
    if send:
        edit_ok(r2, "remove", leaf)
        return
    gr = {"graceful-restart": {"send-end-of-rib": False}}
    edit_ok(r2, "merge", l3vpn_bgp(vrf), {"frr-bgp:bgp": gr})


def r1_default(r1, **leaves):
    "Merge leaves into r1's default instance."
    edit_ok(r1, "merge", R1_DEFAULT, {"frr-bgp:bgp": leaves})


def r1_default_mode(r1, mode):
    "r1's default instance is a restarter, or a helper (mode None)."
    if mode is None:
        edit_ok(r1, "remove", R1_DEFAULT + "/graceful-restart/mode")
        return
    r1_default(r1, **{"graceful-restart": {"mode": mode}})


def r1_default_restarts(r1):
    "r1's default instance is enabled as a restarter, in one commit."
    gr = {"mode": "restarter"}
    r1_default(r1, **{"admin-state": "enable", "graceful-restart": gr})


def r1_absent_mode(r1, mode):
    "r1's absent neighbor has mode, or none of its own."
    if mode is None:
        edit_ok(r1, "remove", R1_ABSENT + "/graceful-restart/mode")
        return
    neighbor = {"address": PEER_ABSENT, "graceful-restart": {"mode": mode}}
    r1_default(r1, neighbor=[neighbor])


def r1_absent_evpn(r1, state):
    "The L2VPN EVPN of r1's absent neighbor has the admin-state state."
    family = {"l2vpn-evpn": {"admin-state": state}}
    r1_default(r1, neighbor=[{"address": PEER_ABSENT, "address-family": family}])


@contextlib.contextmanager
def held_load(r1):
    """A load of the configuration into r1's bgpd that brings nothing and ends
    with the block: a vtysh on a pipe, as vtysh -b sends a file."""
    path = os.path.join(r1.gearlogdir, "held_load.out")
    with open(path, "w") as out:
        loader = r1.net.popen(
            ["vtysh", "-d", "bgpd"], stdin=subprocess.PIPE, stdout=out, stderr=out
        )
        try:
            log = Log(r1, "bgpd")
            for line in ("configure terminal", "XFRR_start_configuration"):
                loader.stdin.write(line + "\n")
                loader.stdin.flush()
            # bgpd logs a command when it runs it
            expect(log.has("XFRR_start_configuration"), "no load begins", count=30)
            yield
            for line in ("XFRR_end_configuration", "end"):
                loader.stdin.write(line + "\n")
        finally:
            loader.stdin.close()
            try:
                loader.wait(timeout=60)
            except subprocess.TimeoutExpired:
                loader.kill()
                raise


def restart_r1(tgen, neighbor_up=False):
    """r1's bgpd restarts with its default instance a shut down helper
    (its neighbor r2 shut down too unless neighbor_up), while r2 holds back
    the End-of-RIB of both its instances. RED's deferral opens: r2's
    NET_RED is deferred. Returns once bgpd's load of its configuration has
    ended, where each instance starts the deferrals of its families: a test
    that changes an instance's mode after the return changes it after that
    start. Returns r1's bgpd and zebra logs from before the restart on."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1_default_mode(r1, None)
    r1_absent_mode(r1, None)
    r1_absent_evpn(r1, "enable")
    edit_ok(r1, "remove", R1_DEFAULT + "/graceful-restart/restart-time")
    r1_default(r1, **{"admin-state": "disable"})
    neighbor = {"address": PEER_DEFAULT}
    if neighbor_up:
        edit_ok(r1, "remove", R1_NEIGHBOR + "/admin-state")
    else:
        neighbor["admin-state"] = "disable"
        r1_default(r1, neighbor=[neighbor])
    for vrf in ("default", "RED"):
        r2_end_of_rib(r2, vrf, False)
    logs = {daemon: Log(r1, daemon) for daemon in ("bgpd", "zebra")}
    r1.net.killRouterDaemons(["bgpd"])
    expect(
        lambda: None
        if session(r2, "RED", "192.168.2.1") != "Established"
        else "r2's RED to r1 still Established",
        "the session stays with bgpd stopped",
    )
    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "starting bgpd: %s" % error
    expect(lambda: check_backend(r1), "bgpd is no backend again", count=90)
    expect(
        session_without_r_bit(r1, "RED", PEER_RED),
        "r1's RED is to wait for r2",
        count=90,
    )
    expect(deferred_in(r1, "RED", NET_RED), "RED defers r2's route", count=30)
    for vrf in ("default", "RED"):
        expect(
            logs["bgpd"].has("GR peer_unshut_after_cfg: All peers in VRF %s " % vrf),
            "bgpd's load of its configuration does not end for %s" % vrf,
            count=30,
        )
    return logs


def red_waits_for_evpn(tgen, logs, opened=True):
    """r2 sends RED's End-of-RIB: RED's deferral ends and RED waits for the
    EVPN wait, r2's NET_RED stays deferred. That wait has opened with a timer
    (opened), or it is still to come."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    timer = (
        "VRF default: Started path-select deferral timer for L2VPN EVPN, duration %ds"
        % SELECT_DEFER
    )
    if opened:
        expect(logs["bgpd"].has(timer), "the EVPN wait does not open", count=30)
    r2_end_of_rib(r2, "RED", True)
    expect(logs["bgpd"].has(SKIPPED), "RED does not wait for the EVPN wait", count=30)
    result = deferred_in(r1, "RED", NET_RED)()
    assert result is None, "while RED waits: %s" % result
    if not opened:
        assert timer not in logs["bgpd"].text(), "the EVPN wait has opened"


def red_selected(tgen, why):
    "RED selects r2's NET_RED: the EVPN wait ended by why."
    expect(
        selected_in(tgen.gears["r1"], "RED", NET_RED),
        "r2's route in RED not selected after %s" % why,
        count=20,
    )


def test_start(tgen):
    """r2's instances end their startup windows, r1 gets its services and
    its session to r2 in RED comes up."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(lambda: check_backend(r1), "no backends", count=90)
    expect(lambda: check_backend(r2), "no backends at r2", count=90)
    r2_logs = Log(r2, "bgpd")
    for vrf in ("default", "RED"):
        edit_ok(r2, "remove", l3vpn_bgp(vrf) + "/admin-state")
    for vrf in ("default", "RED"):
        expect(
            r2_logs.has("VRF %s: Startup timer expired" % vrf),
            "r2's %s says it restarted itself" % vrf,
            count=30,
        )
    edits_ok(r1, with_base(SERVICES, DEFAULT_BGP))
    expect(
        lambda: None
        if session(r1, "RED", PEER_RED) == "Established"
        else "r1's RED to r2 is not up",
        "no session in RED",
        count=90,
    )
    expect(selected_in(r1, "RED", NET_RED), "r2's route in RED", count=30)


def test_wait_ends_with_the_last_family(tgen):
    """The default instance's session to r2 comes up: its IPv4 unicast
    deferral opens beside that of L2VPN EVPN. RED waits. r2's End-of-RIB ends
    IPv4, RED waits on. Then the absent neighbor loses L2VPN EVPN, and with it
    the default instance's last deferral ends."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    logs = restart_r1(tgen, neighbor_up=True)
    LAST_FAMILY_LOGS.update(logs)
    r1_default_restarts(r1)
    expect(
        session_without_r_bit(r1, "default", PEER_DEFAULT),
        "r1's default instance is to wait for r2",
        count=60,
    )
    expect(
        deferred_in(r1, "default", NET_DEFAULT),
        "the default instance defers r2's route",
        count=30,
    )
    red_waits_for_evpn(tgen, logs)
    r2_end_of_rib(r2, "default", True)
    expect(
        selected_in(r1, "default", NET_DEFAULT),
        "the default instance's IPv4 deferral does not end",
        count=30,
    )
    result = deferred_in(r1, "RED", NET_RED)()
    assert result is None, "behind the end of IPv4: %s" % result
    r1_absent_evpn(r1, "disable")
    red_selected(tgen, "the default instance's last deferral")


def test_evpn_table_complete_at_zebra(tgen):
    """After the wait of the test before, zebra was told that bgpd's routes
    of the EVPN table of the default VRF are complete."""
    logs = LAST_FAMILY_LOGS
    assert logs, "the test before did not restart r1"
    expect(
        logs["zebra"].has("vrf default(0) route update complete for AFI 3, SAFI 5"),
        "zebra is not told that the EVPN table is complete",
        count=20,
    )


def test_wait_ends_with_the_startup_window(tgen):
    """A load of the configuration runs when the default instance becomes a
    restarter: its EVPN wait would open behind the load. RED waits, then the
    default instance's startup window ends, while the load still runs."""
    r1 = tgen.gears["r1"]
    logs = restart_r1(tgen)
    with held_load(r1):
        r1_default_mode(r1, "restarter")
        red_waits_for_evpn(tgen, logs, opened=False)
        # enabling the instance starts its startup window again, short
        r1_default(r1, **{"graceful-restart": {"restart-time": STARTUP_SHORT}})
        r1_default(r1, **{"admin-state": "enable"})
        expect(
            logs["bgpd"].has("VRF default: Startup timer expired"),
            "the default instance's startup window does not end",
            count=STARTUP_SHORT + 30,
        )
        red_selected(tgen, "the end of the startup window")


def test_wait_ends_with_the_mode_of_the_instance(tgen):
    """The default instance has no session. RED waits, then the default
    instance changes from restarter to helper."""
    r1 = tgen.gears["r1"]
    logs = restart_r1(tgen)
    r1_default_restarts(r1)
    red_waits_for_evpn(tgen, logs)
    r1_default_mode(r1, None)
    assert "VRF default: Startup timer expired" not in logs["bgpd"].text()
    red_selected(tgen, "the change to helper")


def test_wait_ends_with_the_mode_of_a_neighbor(tgen):
    """The default instance is a helper with no session, its absent neighbor a
    restarter of its own. RED waits, then the neighbor changes to helper."""
    r1 = tgen.gears["r1"]
    logs = restart_r1(tgen)
    # in one commit: the table of an instance that is shut down has nobody to
    # wait for, and one that has ended and said so opens no wait again
    absent = {"address": PEER_ABSENT, "graceful-restart": {"mode": "restarter"}}
    r1_default(r1, **{"admin-state": "enable", "neighbor": [absent]})
    red_waits_for_evpn(tgen, logs)
    r1_absent_mode(r1, "helper")
    assert "VRF default: Startup timer expired" not in logs["bgpd"].text()
    red_selected(tgen, "the neighbor's change to helper")


def test_no_wait_without_a_neighbor_for_evpn(tgen):
    """The default instance becomes a restarter without a neighbor for L2VPN
    EVPN: no EVPN route can come, RED selects with its own End-of-RIB."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    logs = restart_r1(tgen)
    r1_absent_evpn(r1, "disable")
    r1_default_restarts(r1)
    r2_end_of_rib(r2, "RED", True)
    red_selected(tgen, "its own End-of-RIB")
    assert SKIPPED not in logs["bgpd"].text(), "RED waits for nobody"


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
