#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An EVPN domain that does not run for a while: its transport is disabled, the
Linux VRF of its underlay is away, or the underlay has no BGP.

r1 runs the domain dc over the vrf entry fabric, whose Linux VRF is ul: bd100
(VNI 100) with the tunnel address 10.0.0.1. Beside it r1 has a BGP of vrf
default without EVPN. r2 runs dc over vrf default with the tunnel address
10.0.0.2. One session, 10.0.0.0/30, between r2 and the BGP of fabric.

- the routes of the neighbor of fabric are shown by the commands that name no
  VRF, also while the transport of dc is disabled: its session stays, and so
  does the EVPN table that is shown. Enabled again dc serves. They are shown too
  when vrf default has no BGP then, and EVPN runs in no instance;
- another domain takes the place of dc over the same instance in one commit;
- the Linux VRF goes and comes: dc serves again. It goes while zebra is away:
  bgpd ends what the zebra before had told it all the same;
- the BGP of fabric goes while dc has a setting that bgpd alone applies: the
  commit is taken, and the setting holds once the BGP is back;
- the setting is written while fabric has no BGP. bgpd restarts, then mgmtd
  and bgpd with the stored configuration: it waits before and behind each, and
  holds with the BGP;
- the BGP of fabric comes back with another AS while the setting waits: it
  holds, and again with the AS of before.

The tests run in order and each leaves the configuration of r1/frr.conf.
"""

import copy
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import config_loads_ok, edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
DOMAIN = SERVICES + "/domain[name='dc']"
# the site of origin of dc, a setting that bgpd alone applies
X_SITE = DOMAIN + "/evpn/mac-vrf-site-of-origin"
SITE = {"as2": {"global-admin": 65000, "local-admin": 55}}
IMET = {"r1": "[3]:[0]:[32]:[10.0.0.1]", "r2": "[3]:[0]:[32]:[10.0.0.2]"}


def vrf_entry(name, router="r1"):
    "The vrf entry name of router's frr.conf."
    with open(os.path.join(CWD, router, "frr.conf"), encoding="utf-8") as conf:
        tree = json.loads(conf.read().split("yang-config json\n", 1)[1])
    entries = [e for e in tree["frr-vrf:vrf"] if e["name"] == name]
    return copy.deepcopy(entries[0])


def bgp_goes(r1, name):
    edit_ok(r1, "delete", vrf_xpath(name, "/frr-bgp:bgp"))


def bgp_comes(r1, name):
    edits_ok(r1, [("merge", vrf_xpath(name), {"frr-vrf:vrf": [vrf_entry(name)]})])


def transport(r1, state):
    "The admin-state of the transport of dc."
    vxlan = {"vxlan": {"admin-state": state}}
    services = {"domain": [{"name": "dc", "transport": vxlan}]}
    edit_ok(r1, "merge", SERVICES, {"frr-services:services": services})


def add_ul(r1):
    r1.cmd_raises("ip link add ul type vrf table 1001")
    r1.cmd_raises("ip link set ul up")
    r1.cmd_raises("ip link set r1-eth0 master ul")


def build_topo(tgen):
    for name in ("r1", "r2"):
        tgen.add_router(name)
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    add_ul(tgen.gears["r1"])
    for name, router in tgen.routers().items():
        # a session of the VRF ul comes in on the listener of that VRF
        router.cmd_raises("sysctl -q -w net.ipv4.tcp_l3mdev_accept=0")
        router.cmd_raises("ip link add br100 type bridge")
        router.cmd_raises("ip link set br100 up")
        router.cmd_raises(
            "ip link add vxlan100 type vxlan id 100 dstport 4789 local %s dev %s-eth0"
            " nolearning" % ("10.0.0.1" if name == "r1" else "10.0.0.2", name)
        )
        router.cmd_raises("ip link set vxlan100 master br100 addrgenmode none")
        router.cmd_raises("ip link set vxlan100 up")
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def show(router, cmd):
    "The JSON object of cmd at router, None where the reply is none."
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def imet_paths(router, origin):
    """The paths of the multicast route of origin in the EVPN table of router,
    as {RD: [path]}, None without an answer."""
    out = show(router, "show bgp l2vpn evpn route detail type multicast json")
    if out is None:
        return None
    found = {}
    for rd, routes in out.items():
        entry = routes.get(IMET[origin]) if isinstance(routes, dict) else None
        if isinstance(entry, dict):
            found[rd] = [path for paths in entry["paths"] for path in paths]
    return found


def serves(tgen):
    """None once r1's route is at r2 and r1's kernel floods to r2."""

    def check():
        at_r2 = imet_paths(tgen.gears["r2"], "r1")
        if not at_r2:
            return "r2 has of r1: %s" % at_r2
        flood = tgen.gears["r1"].cmd("bridge fdb show dev vxlan100")
        return None if "10.0.0.2" in flood else "r1 floods to: %s" % flood

    return check


def r1_gone_at_r2(tgen):
    def check():
        at_r2 = imet_paths(tgen.gears["r2"], "r1")
        return None if at_r2 == {} else "r2 has of r1: %s" % at_r2

    return check


def r1_has_no_route(tgen):
    "None once r1 has no route of its own in the EVPN table of fabric."

    def check():
        own = imet_paths(tgen.gears["r1"], "r1")
        return None if own == {} else "r1 has of itself: %s" % own

    return check


def test_start(tgen):
    "dc serves over fabric."
    expect(serves(tgen), "dc at the start", count=90)


def neighbor_has_the_route(r1):
    "None once both shows of the routes of a neighbor have r2's route."

    def check():
        for rd in ("", "rd all "):
            cmd = "show bgp l2vpn evpn %sneighbors 10.0.0.2 routes json" % rd
            out = r1.vtysh_cmd(cmd)
            if IMET["r2"] not in out:
                return "%s: %s" % (cmd, out)
        return None

    return check


def test_routes_of_a_neighbor(tgen):
    "The shows of the routes of a neighbor find it in fabric."
    r1 = tgen.gears["r1"]
    expect(neighbor_has_the_route(r1), "r2's route by its neighbor", count=20)


def test_another_domain_takes_the_place(tgen):
    """dc goes and dc2 comes over the same instance in one commit, bd100 with
    it. Then back."""
    r1 = tgen.gears["r1"]

    def replaced(old, new):
        bd = SERVICES + "/vpls[name='bd100']/domain[name='%s']" % old
        services = {
            "domain": [
                {"name": new, "underlay-vrf": "fabric", "transport": {"vxlan": {}}}
            ],
            "vpls": [
                {"name": "bd100", "domain": [{"name": new, "evpn": {"vni": 100}}]}
            ],
        }
        edits_ok(
            r1,
            [
                ("delete", bd, None),
                ("delete", SERVICES + "/domain[name='%s']" % old, None),
                ("merge", SERVICES, {"frr-services:services": services}),
            ],
        )

        def names_it():
            out = show(r1, "show bgp l2vpn evpn domain json")
            return None if out and list(out) == [new] else out

        expect(names_it, "the domain %s" % new, count=20)
        expect(serves(tgen), "the domain %s" % new, count=90)

    replaced("dc", "dc2")
    replaced("dc2", "dc")


def test_transport_disabled_and_enabled(tgen):
    """The transport of dc is disabled: r1's route is gone at r2, and r2's
    stays in the EVPN table of fabric, whose session is up. Enabled again."""
    r1 = tgen.gears["r1"]

    def has_the_route():
        out = show(r1, "show bgp vrf ul l2vpn evpn summary json") or {}
        peer = out.get("peers", {}).get("10.0.0.2", {})
        return None if peer.get("pfxRcd") else "the neighbor of fabric: %s" % peer

    def shows_the_route():
        out = imet_paths(r1, "r2")
        return None if out else "the EVPN table shown has of r2: %s" % out

    transport(r1, "disable")
    try:
        expect(r1_gone_at_r2(tgen), "r1's route with the transport disabled")
        expect(has_the_route, "r2's route in fabric")
        expect(shows_the_route, "the table of fabric")
        expect(neighbor_has_the_route(r1), "r2's route by its neighbor")
    finally:
        transport(r1, "enable")
    expect(serves(tgen), "dc with the transport enabled", count=90)


def test_routes_of_a_neighbor_without_the_evpn_instance(tgen):
    """The transport of dc is disabled and vrf default has no BGP, so EVPN runs
    in no instance: the shows find the neighbor in fabric all the same. For one
    that is no neighbor of anybody the instance answers that dc names. Without
    that one too nobody is there to answer."""
    r1 = tgen.gears["r1"]

    def nobody_has_it(answer):
        def check():
            for rd in ("", "rd all "):
                cmd = "show bgp l2vpn evpn %sneighbors 10.9.9.9 routes json" % rd
                out = r1.vtysh_cmd(cmd)
                if answer not in out:
                    return "%s: %s" % (cmd, out)
            return None

        return check

    transport(r1, "disable")
    try:
        bgp_goes(r1, "default")
        try:
            expect(neighbor_has_the_route(r1), "r2's route by its neighbor")
            has_none = "No such neighbor in this view/vrf"
            expect(nobody_has_it(has_none), "a neighbor that nobody has")
            bgp_goes(r1, "fabric")
            try:
                no_bgp = "Default BGP instance not found"
                expect(nobody_has_it(no_bgp), "a neighbor without any BGP")
            finally:
                bgp_comes(r1, "fabric")
        finally:
            bgp_comes(r1, "default")
    finally:
        transport(r1, "enable")
    expect(serves(tgen), "dc with the transport enabled", count=90)


def test_linux_vrf_goes_and_comes(tgen):
    "The Linux VRF of fabric is removed and made again under one commit."
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del ul")
    expect(r1_gone_at_r2(tgen), "r1's route without ul")
    expect(r1_has_no_route(tgen), "r1's own table without ul")
    add_ul(r1)
    expect(serves(tgen), "dc with ul made again", count=90)


def test_zebra_comes_back_without_the_linux_vrf(tgen):
    """The Linux VRF of fabric is removed while zebra is away. The next zebra
    has nothing of dc to end, and none of what bgpd has from the one before."""
    r1 = tgen.gears["r1"]
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    r1.cmd_raises("ip link del ul")
    start_router_daemons(tgen, "r1", ["zebra"])
    try:
        expect(r1_has_no_route(tgen), "r1's own table with the next zebra")
    finally:
        add_ul(r1)
    expect(serves(tgen), "dc with ul made again", count=90)


def test_setting_without_the_bgp(tgen):
    """dc has a site of origin, which bgpd alone applies. The BGP of fabric is
    removed: the commit is taken, r1's route is gone. It is back: r1's route
    has the site."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    site = {"as2": {"global-admin": 65000, "local-admin": 55}}

    def has_site(wanted):
        def check():
            paths = [p for ps in (imet_paths(r2, "r1") or {}).values() for p in ps]
            sites = [
                "SoO:65000:55" in p.get("extendedCommunity", {}).get("string", "")
                for p in paths
            ]
            good = sites and all(s == wanted for s in sites)
            return None if good else "r1's route at r2: %s" % paths

        return check

    edit_ok(
        r1,
        "merge",
        SERVICES,
        {
            "frr-services:services": {
                "domain": [{"name": "dc", "evpn": {"mac-vrf-site-of-origin": site}}]
            }
        },
    )
    try:
        expect(has_site(True), "the site at the start")
        bgp_goes(r1, "fabric")
        try:
            expect(r1_gone_at_r2(tgen), "r1's route without the BGP")
        finally:
            bgp_comes(r1, "fabric")
        expect(has_site(True), "the site with the BGP back", count=90)
    finally:
        edit_ok(r1, "delete", DOMAIN + "/evpn/mac-vrf-site-of-origin")
    expect(has_site(False), "without the site")


def write_site(r1):
    "dc gets the site of origin."
    domain = {"name": "dc", "evpn": {"mac-vrf-site-of-origin": SITE}}
    edit_ok(r1, "merge", SERVICES, {"frr-services:services": {"domain": [domain]}})


def site_waits(r1):
    "A check: the show of r1 names the site as waiting for the BGP, and nothing else."
    want = [
        {"path": "%s/as2/%s" % (X_SITE, leaf), "reason": "underlay BGP not running"}
        for leaf in ("global-admin", "local-admin")
    ]

    def check():
        out = show(r1, "show bgp l2vpn evpn domain name dc json") or {}
        got = out.get("dc", {}).get("waitingSettings")
        return None if got == want else "waiting: %s" % got

    return check


def site_holds(tgen):
    "A check: r1's route at r2 has the site, and nothing waits at r1."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    def check():
        paths = [p for ps in (imet_paths(r2, "r1") or {}).values() for p in ps]
        good = paths and all(
            "SoO:65000:55" in p.get("extendedCommunity", {}).get("string", "")
            for p in paths
        )
        if not good:
            return "r1's route at r2: %s" % paths
        out = show(r1, "show bgp l2vpn evpn domain name dc json") or {}
        got = out.get("dc", {}).get("waitingSettings")
        return None if got == [] else "waiting: %s" % got

    return check


def test_setting_waits_over_restarts(tgen):
    """The site of origin is written while fabric has no BGP. bgpd restarts and
    gets the configuration of mgmtd, then mgmtd and bgpd restart and take the
    stored one. The show names the setting before and behind each. The BGP
    comes: r1's route has the site."""
    r1 = tgen.gears["r1"]
    bgp_goes(r1, "fabric")
    try:
        write_site(r1)
        expect(site_waits(r1), "the site without the BGP")
        r1.vtysh_cmd("write memory")
        for daemons in (["bgpd"], ["mgmtd", "bgpd"]):
            kill_router_daemons(tgen, "r1", daemons, save_config=False)
            start_router_daemons(tgen, "r1", daemons)
            config_loads_ok(r1)
            expect(site_waits(r1), "the site behind a restart of %s" % daemons, 90)
    finally:
        bgp_comes(r1, "fabric")
    expect(site_holds(tgen), "the site with the BGP", count=90)
    edit_ok(r1, "delete", X_SITE)


def test_bgp_comes_with_another_as(tgen):
    """The site waits for the BGP of fabric, which comes with the AS 65001, as
    r2's does, and later with 65000 again: r1's route has the site each time."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    places = ((r1, "fabric"), (r2, "default"))
    for as_number in (65001, 65000):
        for router, name in places:
            bgp_goes(router, name)
        write_site(r1)
        expect(site_waits(r1), "the site before the BGP with AS %d" % as_number)
        for router, name in places:
            entry = vrf_entry(name, router.name)
            entry["frr-bgp:bgp"]["autonomous-system"] = as_number
            edits_ok(router, [("merge", vrf_xpath(name), {"frr-vrf:vrf": [entry]})])
        expect(site_holds(tgen), "the site with the AS %d" % as_number, count=90)
        summary = show(r1, "show bgp vrf ul l2vpn evpn summary json") or {}
        assert summary.get("as") == as_number, summary
    edit_ok(r1, "delete", X_SITE)
    expect(serves(tgen), "dc at the end", count=90)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
