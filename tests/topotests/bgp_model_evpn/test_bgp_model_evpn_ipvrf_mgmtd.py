#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
mgmtd of r1 (zebra, mgmtd, bgpd --model) restarted under a tree of
IP-VRFs: RED (L3VNI 4001, a configured RD, its default route, the bridge
domain bd100 advertising its subnet into RED) and BLUE (L3VNI 4002, the
auto RD, its connected subnet, a manual export route-target list).

A model bgpd lives for one connection to mgmtd (doc/user/bgp.rst, "One
bgpd for one connection to mgmtd"): mgmtd stopped, bgpd ends with a log
line and its routes go from r2; zebra runs on with the VNIs of the tree.
mgmtd started with the written configuration, then bgpd: r2 holds what it
held live (r1's routes by RD with their route targets, next hops and
Router's MACs, and what r2 imports of them), r1's bgpd and zebra hold
what they held live, and a live edit after the restart applies.

r2 is a VTEP with the L3VNIs 4001 (VRF RED) and 4002 (VRF BLUE).
r1 has the VRFs RED (vxlan4001, SVI br4001, br100 with VNI 100 and
10.10.100.0/24) and BLUE (vxlan4002, br4002, 10.10.2.0/24 on blue1).

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
BLUE_NET = "10.10.2.0"
BD_NET = "10.10.100.0"
EXTRA = "10.10.9.0"
RED_RD = "65000:41"
BLUE_AUTO = "10.0.0.1:4002"
BD_AUTO = "10.0.0.1:100"

BASE = {
    "frr-bgp:bgp": {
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
}


def rt5(net, plen=24):
    "The key of the RT-5 of net (prefixevpn_prefix2str(), lib/prefix.c)."
    return "[5]:[0]:[%d]:[%s]" % (plen, net)


def red():
    """RED without a BGP container of its own: its default route and the
    subnet of bd100 under the configured RD 65000:41."""
    return {
        "name": "RED",
        "domain": [
            {
                "name": "dc",
                "evpn": {
                    "l3vni": 4001,
                    "rd": {"as2": {"administrator": 65000, "assigned-number": 41}},
                    "ip-prefix-routes": {
                        "ipv4": {
                            "advertise": "enable",
                            "originate-default-route": "enable",
                        }
                    },
                },
            }
        ],
        "vpls": [
            {
                "name": "bd100",
                "domain": [
                    {
                        "name": "dc",
                        "evpn": {"vni": 100, "advertise-subnet-prefix-route": "enable"},
                    }
                ],
            }
        ],
    }


def blue(network=False):
    """BLUE with the auto RD, its connected subnet (and the network EXTRA
    without a route of the RIB behind it, with network) and the export
    route targets 65000:4002 (r2's import) and 65000:902."""
    family = {"redistribute": [{"protocol": "connected"}]}
    bgp = {"address-family": {"ipv4-unicast": family}}
    if network:
        family["network"] = [{"prefix": EXTRA + "/24"}]
        bgp["network-requires-rib-route"] = False
    rts = [{"global-admin": 65000, "local-admin": n} for n in (4002, 902)]
    return {
        "name": "BLUE",
        "domain": [
            {
                "name": "dc",
                "evpn": {
                    "l3vni": 4002,
                    "ip-prefix-routes": {"ipv4": {"advertise": "enable"}},
                    "route-target": {"export": {"as2": rts}},
                },
            }
        ],
        "frr-bgp:bgp": bgp,
    }


def services(network=False):
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
            "l3vpn": [red(), blue(network)],
        }
    }


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


def add_vni(router, vni, vrf):
    "VXLAN device vxlan<vni> in the bridge br<vni> of vrf, the SVI."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def build_topo(tgen):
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
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        add_vrf(router, "RED", 10)
        add_vrf(router, "BLUE", 20)
        add_vni(router, 4001, "RED")
        add_vni(router, 4002, "BLUE")
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add blue1 type dummy")
    r1.cmd_raises("ip link set blue1 master BLUE")
    r1.cmd_raises("ip addr add 10.10.2.1/24 dev blue1")
    r1.cmd_raises("ip link set blue1 up")
    add_vni(r1, 100, "RED")
    r1.cmd_raises("ip addr add 10.10.100.1/24 dev br100")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_mgmtd/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf_mgmtd/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def vtysh_json(router, cmd):
    """The JSON object of cmd at router; None where the reply is no JSON
    object (no output, "% bgpd unavailable"): no answer is no empty table,
    a check that reads None fails."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def r1_routes_at_r2(tgen):
    """r1's IP prefix and IMET routes in r2's EVPN table (r2's own RDs are
    10.0.0.2:N): "<RD> <key>" to the sorted (next hops, extended
    communities) of its paths; None where bgpd did not answer (the table's
    answer counts its prefixes, numPrefix)."""
    found = {}
    for kind in ("prefix", "multicast"):
        out = vtysh_json(
            tgen.gears["r2"], "show bgp l2vpn evpn route detail type %s json" % kind
        )
        if out is None or "numPrefix" not in out:
            return None
        for rd, entry in out.items():
            if not isinstance(entry, dict) or rd.startswith(LO["r2"] + ":"):
                continue
            for key, route in entry.items():
                if not key.startswith("[") or not isinstance(route, dict):
                    continue
                found["%s %s" % (rd, key)] = sorted(
                    (
                        sorted(n.get("ip") for n in path.get("nexthops", [])),
                        path.get("extendedCommunity", {}).get("string", ""),
                    )
                    for group in route.get("paths", [])
                    for path in group
                )
    return found


def r2_imports(tgen):
    "The prefixes of r2's VRFs RED and BLUE (imported from r1's routes), sorted."
    found = {}
    for vrf in ("RED", "BLUE"):
        out = vtysh_json(tgen.gears["r2"], "show bgp vrf %s ipv4 unicast json" % vrf)
        found[vrf] = sorted((out or {}).get("routes", {}))
    return found


def zebra_vnis(r1):
    "zebra's VNIs at r1: VNI to (type, tenant VRF, VXLAN device); None if no answer."
    out = vtysh_json(r1, "show evpn vni json")
    if out is None:
        return None
    return {
        vni: (entry.get("type"), entry.get("tenantVrf"), entry.get("vxlanIf"))
        for vni, entry in out.items()
        if isinstance(entry, dict)
    }


def r1_state(tgen):
    """r1's state: bgpd's state lines, the L3VNI of each instance and
    zebra's VNIs."""
    r1 = tgen.gears["r1"]
    l3vnis = {}
    for vrf in ("RED", "BLUE"):
        out = vtysh_json(r1, "show bgp vrfs %s json" % vrf) or {}
        l3vnis[vrf] = (out.get(vrf) or {}).get("l3vni")
    lines = [l.strip() for l in r1.vtysh_cmd("show bgp state-text").splitlines()]
    return {
        "state": sorted(l for l in lines if l),
        "l3vni": l3vnis,
        "zebra": zebra_vnis(r1),
    }


def view(tgen):
    "What a restart must give again: at r2 and at r1."
    return {
        "routes": r1_routes_at_r2(tgen),
        "imports": r2_imports(tgen),
        "r1": r1_state(tgen),
    }


def view_is(tgen, want):
    def check():
        got = view(tgen)
        return None if got == want else "now %s, live %s" % (got, want)

    return check


def rt5_at_r2(tgen, rd, net, plen=24, present=True, ecoms=()):
    """A check: r2 has r1's RT-5 of net under rd (carrying each of ecoms),
    or not."""

    def check():
        routes = r1_routes_at_r2(tgen)
        if routes is None:
            return "r2 did not answer"
        paths = routes.get("%s %s" % (rd, rt5(net, plen)))
        if not present:
            return None if not paths else "RT-5 of %s under %s at r2" % (net, rd)
        if not paths:
            return "no RT-5 of %s under %s at r2" % (net, rd)
        got = paths[0][1].split()
        missing = [c for c in ecoms if c not in got]
        return None if not missing else "RT-5 of %s under %s: %s" % (net, rd, got)

    return check


def session(tgen, up=True):
    """A check: r2's session to r1 is established (up), or r2 names its
    neighbor r1 in another state: a reply without the neighbor is no answer."""

    def check():
        out = vtysh_json(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json")
        neighbor = (out or {}).get("192.168.1.1")
        state = neighbor.get("bgpState") if isinstance(neighbor, dict) else None
        if state is None:
            return "r2 did not answer for its neighbor r1: %s" % out
        return None if (state == "Established") == up else "r2 to r1: %s" % state

    return check


def backends(r1, names, present=True):
    "A check: the daemons names are backends of mgmtd (present), or none of them is."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        missing = [n for n in names if (n in out) != present]
        return None if not missing else "backends %s: %s" % (missing, out)

    return check


def running(r1):
    "The daemons that run in r1."
    return [name for name, _ in r1.net.listDaemons()]


# the view of the live tree, before mgmtd is restarted
LIVE = {}


#
# the tests
#


def test_tree_live(tgen):
    """The base instance and the tree by live edits: r2 has RED's default
    route and bd100's subnet under 65000:41, BLUE's subnet under its auto
    RD with both route targets, bd100's IMET route, and imports them. The
    configuration written."""
    r1 = tgen.gears["r1"]
    expect(backends(r1, ["bgpd", "zebra"]), "bgpd or zebra is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    edit_ok(r1, "replace", ROOT, with_base(services(), BASE))
    expect(session(tgen), "no session", count=90)
    expect(rt5_at_r2(tgen, RED_RD, "0.0.0.0", 0), "RED's default route", count=90)
    expect(rt5_at_r2(tgen, RED_RD, BD_NET), "bd100's subnet")
    expect(
        rt5_at_r2(tgen, BLUE_AUTO, BLUE_NET, ecoms=("RT:65000:4002", "RT:65000:902")),
        "BLUE's subnet",
    )

    def imported():
        got = r2_imports(tgen)
        if BD_NET + "/24" in got["RED"] and BLUE_NET + "/24" in got["BLUE"]:
            return None
        return "r2 imports %s" % got

    expect(imported, "r2 does not import r1's routes")

    def imet():
        routes = r1_routes_at_r2(tgen) or {}
        if any(key.startswith(BD_AUTO + " [3]") for key in routes):
            return None
        return "no IMET route of bd100 at r2: %s" % sorted(routes)

    expect(imet, "bd100's IMET route")
    LIVE["view"] = view(tgen)
    assert "[OK]" in r1.vtysh_cmd("write memory")


def test_mgmtd_stopped(tgen):
    """mgmtd stopped: bgpd ends and says why, r2's session goes down and
    r2 holds nothing of r1; zebra runs on with the VNIs it held."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["mgmtd"])

    def bgpd_ended():
        names = running(r1)
        return None if "bgpd" not in names else "bgpd still runs: %s" % names

    expect(bgpd_ended, "bgpd did not end with mgmtd")
    log = r1.run("cat %s/bgpd.log" % r1.gearlogdir)
    assert "bgpd ends: the connection to mgmtd is lost" in log, "no line in bgpd's log"
    # bgpd ended as it should: its log takes no test marker until it runs again
    r1.net.daemonsEndedByTest(["bgpd"])
    expect(session(tgen, False), "r2's session stays up")

    def r1_routes_gone():
        routes = r1_routes_at_r2(tgen)
        if routes is None:
            return "r2 did not answer for its EVPN table"
        return None if routes == {} else "r2 holds %s" % sorted(routes)

    expect(r1_routes_gone, "r2 holds r1's routes without r1's bgpd")
    assert "zebra" in running(r1), "zebra ended with mgmtd: %s" % running(r1)

    def zebra_holds():
        got = zebra_vnis(r1)
        want = LIVE["view"]["r1"]["zebra"]
        return None if got == want else "zebra's VNIs %s, live %s" % (got, want)

    expect(zebra_holds, "zebra without mgmtd and bgpd")


def test_mgmtd_started(tgen):
    """mgmtd started with the written configuration, then bgpd: r2 holds
    r1's routes and imports as live, r1's bgpd and zebra hold the state
    they held live."""
    r1 = tgen.gears["r1"]
    error = r1.net.startRouterDaemons(["mgmtd"], replay_config=True)
    assert error == "", "starting mgmtd: %s" % error
    config_loads_ok(r1)
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", "starting bgpd: %s" % error
    expect(backends(r1, ["bgpd", "zebra"]), "bgpd or zebra is no backend again")
    expect(session(tgen), "no session after mgmtd restarted", count=90)
    expect(view_is(tgen, LIVE["view"]), "r1 after mgmtd restarted", count=90)


def test_live_edit_after_the_restart(tgen):
    "A network of BLUE added: at r2 under BLUE's auto RD; removed: gone."
    r1 = tgen.gears["r1"]
    edit_ok(r1, "replace", ROOT, with_base(services(network=True), BASE))
    expect(rt5_at_r2(tgen, BLUE_AUTO, EXTRA), "the network after the restart")
    edit_ok(r1, "replace", ROOT, with_base(services(), BASE))
    expect(rt5_at_r2(tgen, BLUE_AUTO, EXTRA, present=False), "the network removed")
    expect(view_is(tgen, LIVE["view"]), "r1 after the edit")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
