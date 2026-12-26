#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An EVPN domain that does not run for a while: the Linux VRF of its underlay is
away, or the underlay has no BGP.

r1 runs the domain dc over the vrf entry fabric, whose Linux VRF is ul: bd100
(VNI 100) with the tunnel address 10.0.0.1. Beside it r1 has a BGP of vrf
default without EVPN. r2 runs dc over vrf default with the tunnel address
10.0.0.2. One session, 10.0.0.0/30, between r2 and the BGP of fabric.

- the Linux VRF goes and comes: dc serves again;
- the BGP of fabric goes while dc has a setting that bgpd alone applies: the
  commit is taken, and the setting holds once the BGP is back.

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
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
DOMAIN = SERVICES + "/domain[name='dc']"
IMET = {"r1": "[3]:[0]:[32]:[10.0.0.1]", "r2": "[3]:[0]:[32]:[10.0.0.2]"}


def vrf_entry(name):
    "The vrf entry name of r1's frr.conf."
    with open(os.path.join(CWD, "r1", "frr.conf"), encoding="utf-8") as conf:
        tree = json.loads(conf.read().split("yang-config json\n", 1)[1])
    entries = [e for e in tree["frr-vrf:vrf"] if e["name"] == name]
    return copy.deepcopy(entries[0])


def bgp_goes(r1, name):
    edit_ok(r1, "delete", vrf_xpath(name, "/frr-bgp:bgp"))


def bgp_comes(r1, name):
    edits_ok(r1, [("merge", vrf_xpath(name), {"frr-vrf:vrf": [vrf_entry(name)]})])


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


def test_start(tgen):
    "dc serves over fabric."
    expect(serves(tgen), "dc at the start", count=90)


def test_linux_vrf_goes_and_comes(tgen):
    "The Linux VRF of fabric is removed and made again under one commit."
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del ul")
    expect(r1_gone_at_r2(tgen), "r1's route without ul")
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


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
