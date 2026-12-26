#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The tenant of a bridge domain is the vrf its configuration names. A bridge
domain without a vrf is layer 2 only, wherever its SVI is.

r1 (zebra, mgmtd, bgpd --model) has the IP-VRF of the L3VNI 4000 in vrf
default and the one of 4001 in RED (VRF RED), both in the domain dc. bd100
(br100 with 10.10.100.1/24, h1 behind it) has its SVI in the default VRF and
is without a vrf in the stored file. bd200 (br200 with 10.10.200.1/24, h2
behind it) is of RED. The L3VNI 4011 has its devices in RED for the test
that changes RED's L3VNI.

r2 is a VTEP with the same two IP-VRFs and no bridge domain, the observer:
where a host of r1 is routed, its MAC/IP route has the L3VNI as second
label, the route target of the IP-VRF and a Router's MAC, and r2 installs a
host route to it over the L3VNI.

Every test puts the state it starts from: none needs the one before.
"""

import os
import re
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
L3VPN = "/frr-vrf:vrf[name='%s']/frr-services:l3vpn"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}

# the L3VNI of the default VRF, RED's, and the one RED changes to
DEFAULT_L3VNI = 4000
RED_L3VNI = 4001
RED_L3VNI_NEXT = 4011

# the host behind each bridge domain and its address
HOSTS = {100: ("h1", "10.10.100.11"), 200: ("h2", "10.10.200.11")}


def add_bridge_vni(router, vni, vrf=None, address=None):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    if address:
        router.cmd_raises("ip addr add %s dev br%d" % (address, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def build_topo(tgen):
    "r1 and r2 on s1, h1 and h2 behind r1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    for vni, (name, address) in HOSTS.items():
        tgen.add_host(name, "%s/24" % address, "via 10.10.%d.1" % vni)
        switch = tgen.add_switch("s-%s" % name)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears[name])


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
        # the bridge of an L3VNI is its L3 SVI
        add_bridge_vni(router, DEFAULT_L3VNI)
        add_bridge_vni(router, RED_L3VNI, vrf="RED")
    add_bridge_vni(r1, RED_L3VNI_NEXT, vrf="RED")
    add_bridge_vni(r1, 100, address="10.10.100.1/24")
    add_bridge_vni(r1, 200, vrf="RED", address="10.10.200.1/24")
    for port, bridge in (("r1-eth1", "br100"), ("r1-eth2", "br200")):
        r1.cmd_raises("ip link set %s master %s" % (port, bridge))
        r1.cmd_raises("ip link set %s up" % port)
    for router in (r1, r2):
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % router.name),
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
# the configuration and the devices of r1
#


def edits(vrf100=None, vrf200="RED", default_l3vni=DEFAULT_L3VNI, red_l3vni=RED_L3VNI):
    """The edits to the services of r1: bd100 of the vrf vrf100, bd200 of
    vrf200 (None: without a vrf), the IP-VRF of each tenant with its L3VNI
    (None: no IP-VRF)."""
    vplss = []
    for vni, vrf in ((100, vrf100), (200, vrf200)):
        vpls = {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}
        if vrf:
            vpls["vrf"] = vrf
        vplss.append(vpls)
    domain = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    out = [
        (
            "replace",
            SERVICES,
            {"frr-services:services": {"domain": [domain], "vpls": vplss}},
        )
    ]
    for vrf, l3vni in (("default", default_l3vni), ("RED", red_l3vni)):
        if l3vni:
            block = {"domain": [{"name": "dc", "evpn": {"l3vni": l3vni}}]}
            out.append(("replace", L3VPN % vrf, {"frr-services:l3vpn": block}))
        else:
            out.append(("remove", L3VPN % vrf, None))
    return out


def configure(r1, **state):
    "One commit of edits(**state)."
    edits_ok(r1, edits(**state))


def br200_in(r1, vrf):
    "bd200's SVI moves into the VRF vrf."
    if vrf == "default":
        r1.cmd_raises("ip link set br200 nomaster")
    else:
        r1.cmd_raises("ip link set br200 master %s" % vrf)
    r1.cmd_raises("ip link set br200 up")


#
# what the routers show
#


def show(router, cmd):
    "router's JSON answer to cmd, a dict."
    out = router.vtysh_cmd(cmd, isjson=True)
    assert isinstance(out, dict), "%s: %s answers %r" % (router.name, cmd, out)
    return out


def check_session(tgen):
    out = show(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json")
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def session_down(tgen):
    return None if check_session(tgen) else "r2 to r1 established"


def backends(r1, *names):
    "A check: mgmtd has exactly names of zebra and bgpd as its backends."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        got = [name for name in ("bgpd", "zebra") if name in out]
        return None if got == sorted(names) else "backends: %s" % got

    return check


def l3vni_up(r1, l3vni, vrf):
    "A check: r1's zebra and bgpd run the L3VNI l3vni in vrf."

    def check():
        zebra = show(r1, "show evpn vni %d json" % l3vni)
        bgp = show(r1, "show bgp l2vpn evpn vni %d json" % l3vni)
        want = {"vni": l3vni, "type": "L3", "tenantVrf": vrf, "state": "Up"}
        want_bgp = {"type": "L3", "inKernel": "True", "modelReason": "none"}
        return topotest.json_cmp(zebra, want) or topotest.json_cmp(bgp, want_bgp)

    return check


def l3vni_down(r1, l3vni):
    "A check: r1's bgpd runs no L3VNI l3vni."

    def check():
        out = show(r1, "show bgp vrfs json")
        if "vrfs" not in out:
            return "r1 answers no table: %s" % out
        held = [name for name, v in out["vrfs"].items() if v.get("l3vni") == l3vni]
        return "L3VNI %d in %s" % (l3vni, held) if held else None

    return check


def bd_is(r1, vni, vrf, reason="none", ended=None):
    """A check: r1's zebra binds vni into vrf with its bridge as SVI, and
    bgpd shows the reason reason for it, live where that is none. ended: zebra
    has ended the VNI for it, bgpd shows it as not published."""

    def check():
        want = {
            "vni": vni,
            "type": "L2",
            "tenantVrf": vrf,
            "sviInterface": "br%d" % vni,
            "state": "Down" if ended else "Up",
        }
        want_bgp = {"modelReason": reason}
        if ended:
            want["downReason"] = ended
            want_bgp = {"modelReason": "not published", "inKernel": "False"}
        elif reason == "none":
            want_bgp["inKernel"] = "True"
        zebra = show(r1, "show evpn vni %d json" % vni)
        bgp = show(r1, "show bgp l2vpn evpn vni %d json" % vni)
        return topotest.json_cmp(zebra, want) or topotest.json_cmp(bgp, want_bgp)

    return check


def members(r1, daemon, l3vni):
    "The L2VNIs daemon (zebra, bgpd) of r1 lists for l3vni, None where it runs none."
    show_l2vpn = "" if daemon == "zebra" else "bgp l2vpn "
    out = show(r1, "show %sevpn vni %d json" % (show_l2vpn, l3vni))
    return sorted(out.get("l2Vnis", [])) if out.get("type") == "L3" else None


def mac_of(host):
    "The MAC address of the host's one interface."
    out = host.cmd_raises("cat /sys/class/net/%s-eth0/address" % host.name)
    mac = out.strip().lower()
    assert re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac), "%r" % mac
    return mac


def host_path(tgen, vni):
    """The path r2 selects of r1's MAC/IP route of the host behind vni, MAC
    and address, under r1's RD of vni; None where it has none."""
    name, address = HOSTS[vni]
    fields = ["2", "0", "48", mac_of(tgen.gears[name]), "32", address]
    out = show(tgen.gears["r2"], "show bgp l2vpn evpn route detail type macip json")
    entry = out.get("%s:%d" % (LO["r1"], vni))
    for prefix, route in entry.items() if isinstance(entry, dict) else ():
        if re.findall(r"\[([^\]]*)\]", prefix) != fields:
            continue
        for paths in route.get("paths", []):
            for path in paths:
                if path.get("bestpath", {}).get("overall"):
                    return path
    return None


def host_form(tgen, vni):
    """How r2 has the host behind vni: the labels of its route, the route
    targets of the two tenants on it, and whether it has a Router's MAC.
    None without the route."""
    path = host_path(tgen, vni)
    if path is None:
        return None
    ecoms = path.get("extendedCommunity", {}).get("string", "").split()
    tenant_rts = [
        "RT:65000:%d" % l3vni for l3vni in (DEFAULT_L3VNI, RED_L3VNI, RED_L3VNI_NEXT)
    ]
    return (
        path.get("vni", ""),
        [ecom for ecom in ecoms if ecom in tenant_rts],
        any(ecom.startswith("Rmac:") for ecom in ecoms),
    )


def host_in_rib(r2, vni, vrf):
    """Whether r2's zebra has the host behind vni installed over r1 in the
    VRF vrf. The table must answer."""
    where = "" if vrf == "default" else " vrf %s" % vrf
    out = show(r2, "show ip route%s json" % where)
    if vrf == "default":
        assert "10.0.0.1/32" in out, "r2 answers no table: %s" % out
    return any(
        route.get("protocol") == "bgp"
        and route.get("installed")
        and any(nh.get("ip") == LO["r1"] for nh in route.get("nexthops", []))
        for route in out.get(HOSTS[vni][1] + "/32", [])
    )


def host_speaks(tgen, vni):
    "The host behind vni talks to its gateway: r1 learns its neighbor entry."
    tgen.gears[HOSTS[vni][0]].run("ping -c 1 -W 1 10.10.%d.1" % vni)


def layer_2_only(tgen, vni):
    """A check: the bridge domain vni is routed nowhere. It is in the list of
    no L3VNI of r1's zebra or bgpd, r2 has its host with one label, without a
    route target of a tenant and without a Router's MAC, and routes to it in
    no VRF. The answer names all that is not so."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    def check():
        host_speaks(tgen, vni)
        form = host_form(tgen, vni)
        if form is None:
            return "r2 has no MAC/IP route of %s" % (HOSTS[vni],)
        wrong = []
        for daemon in ("zebra", "bgpd"):
            for l3vni in (DEFAULT_L3VNI, RED_L3VNI):
                if vni in (members(r1, daemon, l3vni) or []):
                    wrong.append("r1's %s lists it for %d" % (daemon, l3vni))
        if form != ("%d" % vni, [], False):
            wrong.append(
                "r2 has its host with labels %s, targets %s, Router's MAC %s" % form
            )
        for vrf in ("default", "RED"):
            if host_in_rib(r2, vni, vrf):
                wrong.append("r2 routes to its host in %s" % vrf)
        return "VNI %d: %s" % (vni, ", ".join(wrong)) if wrong else None

    return check


def routed(tgen, vni, vrf, l3vni):
    """A check: the bridge domain vni is routed in vrf by l3vni: in its list
    at r1's zebra and bgpd and in no other, its host at r2 with the L3VNI's
    label and route target and a Router's MAC, and in r2's RIB of vrf where
    r2 has the L3VNI."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    def check():
        host_speaks(tgen, vni)
        for other in (DEFAULT_L3VNI, RED_L3VNI, RED_L3VNI_NEXT):
            for daemon in ("zebra", "bgpd"):
                if (vni in (members(r1, daemon, other) or [])) != (other == l3vni):
                    return "r1's %s lists for %d: %s" % (
                        daemon,
                        other,
                        members(r1, daemon, other),
                    )
        form = host_form(tgen, vni)
        if form != ("%d/%d" % (vni, l3vni), ["RT:65000:%d" % l3vni], True):
            return "the host of VNI %d at r2: %s" % (vni, form)
        if l3vni != RED_L3VNI_NEXT and not host_in_rib(r2, vni, vrf):
            return "r2 has no route to the host of VNI %d in %s" % (vni, vrf)
        return None

    return check


def start_from(tgen, **state):
    """r1 with all daemons, bd200's SVI in RED and the configuration
    edits(**state): the session is up, both bridge domains are live and the
    L3VNIs that state has are."""
    r1 = tgen.gears["r1"]
    # a failed test may have left one stopped
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    start_daemons(r1, *[name for name in ("zebra", "bgpd") if name not in out])
    br200_in(r1, "RED")
    configure(r1, **state)
    expect(lambda: check_session(tgen), "no session")
    expect(bd_is(r1, 100, "default"), "bd100 at r1")
    expect(bd_is(r1, 200, "RED"), "bd200 at r1")
    for key, own, vrf in (
        ("default_l3vni", DEFAULT_L3VNI, "default"),
        ("red_l3vni", RED_L3VNI, "RED"),
    ):
        if state.get(key, own):
            expect(l3vni_up(r1, state.get(key, own), vrf), "the L3VNI of %s" % vrf)
        else:
            expect(l3vni_down(r1, own), "the L3VNI of %s stays" % vrf)


def start_daemons(r1, *names):
    """The stopped daemons names of r1 started, zebra and bgpd backends of
    mgmtd. They take what mgmtd has: the stored file is not loaded again."""
    if names:
        error = r1.net.startRouterDaemons(list(names), replay_config=False)
        assert not error, "starting %s: %s" % (names, error)
    expect(backends(r1, "zebra", "bgpd"), "a backend is missing", count=120)


#
# a bridge domain without a vrf, its SVI in the default VRF
#


def test_without_a_vrf_at_the_start(tgen):
    """bd100 has no vrf in the stored file and its SVI is in the default VRF
    beside the L3VNI 4000: layer 2 only."""
    r1 = tgen.gears["r1"]
    expect(backends(r1, "zebra", "bgpd"), "a backend is missing", count=120)
    expect(lambda: check_session(tgen), "no session", count=120)
    expect(l3vni_up(r1, DEFAULT_L3VNI, "default"), "the default L3VNI at r1")
    expect(l3vni_up(r1, RED_L3VNI, "RED"), "RED's L3VNI at r1")
    expect(bd_is(r1, 100, "default"), "bd100 at r1")
    expect(routed(tgen, 200, "RED", RED_L3VNI), "RED's bd200")
    expect(layer_2_only(tgen, 100), "bd100 without a vrf", count=30)


def test_vrf_default(tgen):
    "bd100 with vrf default: routed by the L3VNI 4000."
    start_from(tgen, vrf100="default")
    expect(routed(tgen, 100, "default", DEFAULT_L3VNI), "bd100 of vrf default")


def test_vrf_taken_and_given(tgen):
    """A commit takes the vrf of bd100, whose SVI stays in the default VRF:
    layer 2 only. Its vrf given again: routed again."""
    r1 = tgen.gears["r1"]
    start_from(tgen, vrf100="default")
    expect(routed(tgen, 100, "default", DEFAULT_L3VNI), "bd100 of vrf default")
    configure(r1)
    expect(bd_is(r1, 100, "default"), "bd100 at r1 without a vrf")
    expect(layer_2_only(tgen, 100), "bd100 lost its vrf", count=30)
    configure(r1, vrf100="default")
    expect(routed(tgen, 100, "default", DEFAULT_L3VNI), "bd100 of vrf default again")


@pytest.mark.parametrize("daemon", ["zebra", "bgpd"])
def test_without_a_vrf_after_a_restart(tgen, daemon):
    "bd100 without a vrf, a daemon of r1 restarted: layer 2 only."
    r1 = tgen.gears["r1"]
    start_from(tgen)
    r1.net.killRouterDaemons([daemon])
    expect(backends(r1, "bgpd" if daemon == "zebra" else "zebra"), "%s stays" % daemon)
    if daemon == "bgpd":
        expect(lambda: session_down(tgen), "the session stays")
    start_daemons(r1, daemon)
    expect(lambda: check_session(tgen), "no session", count=120)
    expect(l3vni_up(r1, DEFAULT_L3VNI, "default"), "the default L3VNI at r1")
    expect(bd_is(r1, 100, "default"), "bd100 at r1")
    expect(layer_2_only(tgen, 100), "bd100 after %s's restart" % daemon, count=30)


def test_without_a_vrf_the_l3vni_goes_and_comes(tgen):
    """bd100 without a vrf while vrf default loses its IP-VRF, layer 2 only,
    and gets it back: layer 2 only."""
    r1 = tgen.gears["r1"]
    start_from(tgen, default_l3vni=None)
    expect(layer_2_only(tgen, 100), "bd100 without the default L3VNI")
    configure(r1)
    expect(l3vni_up(r1, DEFAULT_L3VNI, "default"), "the default L3VNI at r1")
    expect(layer_2_only(tgen, 100), "bd100 with the default L3VNI back", count=30)


#
# a bridge domain that gets a tenant and loses it, its SVI moved before and after
#


def test_from_no_vrf_to_a_tenant(tgen):
    """bd200 without a vrf and its SVI in the default VRF becomes RED's, the
    commit first and then the SVI, and the other way round: not published
    while the SVI is in the other VRF, then routed by RED's L3VNI."""
    r1 = tgen.gears["r1"]
    for commit_first in (True, False):
        start_from(tgen)
        br200_in(r1, "default")
        configure(r1, vrf200=None)
        expect(bd_is(r1, 200, "default"), "bd200 without a vrf")
        if commit_first:
            configure(r1)
            expect(
                bd_is(r1, 200, "default", ended="vrf-mismatch"),
                "RED's, its SVI in default",
            )
            br200_in(r1, "RED")
        else:
            br200_in(r1, "RED")
            expect(
                bd_is(r1, 200, "RED", ended="vrf-mismatch"),
                "without a vrf, its SVI in RED",
            )
            configure(r1)
        expect(bd_is(r1, 200, "RED"), "bd200 of RED")
        expect(routed(tgen, 200, "RED", RED_L3VNI), "commit first: %s" % commit_first)


@pytest.mark.parametrize("first", ["commit", "device"])
def test_from_a_tenant_to_no_vrf(tgen, first):
    """bd200 of RED loses its vrf and its SVI moves to the default VRF, the
    commit or the device first: layer 2 only at the end."""
    r1 = tgen.gears["r1"]
    start_from(tgen)
    expect(routed(tgen, 200, "RED", RED_L3VNI), "RED's bd200")
    if first == "commit":
        configure(r1, vrf200=None)
        expect(
            bd_is(r1, 200, "RED", ended="vrf-mismatch"),
            "without a vrf, its SVI in RED",
        )
        br200_in(r1, "default")
    else:
        br200_in(r1, "default")
        expect(
            bd_is(r1, 200, "default", ended="vrf-mismatch"),
            "RED's, its SVI in default",
        )
        configure(r1, vrf200=None)
    expect(bd_is(r1, 200, "default"), "bd200 without a vrf")
    expect(layer_2_only(tgen, 200), "bd200 lost its tenant", count=30)


#
# zebra restarts
#


def test_zebra_restarts_with_the_same_state(tgen):
    """zebra restarts with nothing changed: r2 keeps the version it has of
    the routes of both hosts, no bridge domain leaves its L3VNI meanwhile."""
    r1 = tgen.gears["r1"]
    start_from(tgen, vrf100="default")
    expect(routed(tgen, 100, "default", DEFAULT_L3VNI), "bd100 of vrf default")
    expect(routed(tgen, 200, "RED", RED_L3VNI), "bd200 of RED")
    before = {vni: host_path(tgen, vni)["lastUpdate"]["epoch"] for vni in HOSTS}
    r1.net.killRouterDaemons(["zebra"])
    expect(backends(r1, "bgpd"), "zebra stays")
    start_daemons(r1, "zebra")
    expect(l3vni_up(r1, DEFAULT_L3VNI, "default"), "the default L3VNI at r1")
    expect(l3vni_up(r1, RED_L3VNI, "RED"), "RED's L3VNI at r1")
    expect(routed(tgen, 100, "default", DEFAULT_L3VNI), "bd100 after the restart")
    expect(routed(tgen, 200, "RED", RED_L3VNI), "bd200 after the restart")
    after = {vni: host_path(tgen, vni)["lastUpdate"]["epoch"] for vni in HOSTS}
    # bgpd makes the epoch from two clocks whose seconds begin at different
    # times, so it differs by one with nothing sent
    again = [vni for vni in HOSTS if abs(after[vni] - before[vni]) > 1]
    assert not again, "r2 got the hosts' routes again: %s, %s" % (before, after)


@pytest.mark.parametrize(
    "old, new", [(None, RED_L3VNI), (RED_L3VNI, RED_L3VNI_NEXT)], ids=["new", "other"]
)
def test_l3vni_configured_while_zebra_is_away(tgen, old, new):
    """RED gets an L3VNI, or another one, while zebra restarts. The new zebra
    adds the L3VNI and bd200, which is as before: bd200 is routed by it."""
    r1 = tgen.gears["r1"]
    start_from(tgen, red_l3vni=old)
    r1.net.killRouterDaemons(["zebra"])
    expect(backends(r1, "bgpd"), "zebra stays")
    configure(r1, red_l3vni=new)
    start_daemons(r1, "zebra")
    expect(l3vni_up(r1, new, "RED"), "RED's L3VNI %d at r1" % new)
    expect(bd_is(r1, 200, "RED"), "bd200 at r1")
    expect(routed(tgen, 200, "RED", new), "bd200 with the L3VNI %d" % new, count=30)


#
# the show
#


@pytest.mark.parametrize(
    "state, ipvrf, reason",
    [
        ({}, "", "no vrf"),
        ({"vrf100": "default"}, "default", "none"),
        (
            {"vrf100": "default", "default_l3vni": None},
            "",
            "the vrf has no L3VNI",
        ),
    ],
    ids=["no-vrf", "linked", "no-l3vni"],
)
def test_show_says_which_ip_vrf_and_why(tgen, state, ipvrf, reason):
    "The show of bd100 names the vrf entry it is routed in, or why in none."
    r1 = tgen.gears["r1"]
    start_from(tgen, **state)
    want = {"ipVrf": ipvrf, "ipVrfReason": reason}

    def check():
        out = show(r1, "show bgp l2vpn evpn vni 100 json")
        got = {key: out.get(key) for key in want}
        return None if got == want else "bd100 shows %s, not %s" % (got, want)

    expect(check, "the show of bd100", count=10)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
