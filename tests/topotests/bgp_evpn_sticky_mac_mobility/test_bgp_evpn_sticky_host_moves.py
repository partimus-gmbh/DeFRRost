#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A host leaves r2 and comes to r1, with its MAC and its address. r2 has the MAC
as a static one or has learned it, and takes it back before the host is at r1.
Its route is gone then, so nothing of it binds r1: r1 has to announce the host.

What differs is what r1 has of the host from before the move. r1 has an address
in the bridge domain and r2 has none, so r2 announces the MAC alone. Where r1 has
talked to the host it holds a neighbor entry of its own, on a MAC that is r2's.
"""

import os
import re

import pytest
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
VNI = 100
R1_VTEP = "10.0.0.1"
R2_VTEP = "10.0.0.2"
R1_ADDRESS = "10.1.0.1"
NOBODY = "10.1.0.99"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    def build(tgen):
        for name in ("r1", "r2"):
            tgen.add_router(name)
        tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth0", "r2-eth0")
        # one host with a port at each VTEP, of which one at a time is up
        tgen.add_host("h1", "10.1.0.10/24", "via %s" % R1_ADDRESS)
        tgen.add_link(tgen.gears["h1"], tgen.gears["r1"], "at-r1", "r1-h1")
        tgen.add_link(tgen.gears["h1"], tgen.gears["r2"], "at-r2", "r2-h1")

    tgen = Topogen(build, request.module.__name__)
    tgen.start_topology()
    for name, vtep in (("r1", R1_VTEP), ("r2", R2_VTEP)):
        router = tgen.gears[name]
        router.cmd_raises("/bin/bash %s/setup.sh %s" % (CWD, vtep))
        for dev in ("br100", "%s-h1" % name):
            router.cmd_raises("ip link set %s addrgenmode none" % dev)
        router.cmd_raises("ip link set %s-h1 master br100 up" % name)
    tgen.gears["r1"].cmd_raises("ip addr add %s/24 dev br100" % R1_ADDRESS)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(fn, *args, count=60):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=count, wait=1)
    assert result is None, result


def zebra_mac(router, mac):
    out = router.vtysh_cmd("show evpn mac vni %d mac %s json" % (VNI, mac), isjson=True)
    return out.get(mac) if isinstance(out, dict) else None


def check_mac(router, mac, **wanted):
    "zebra's entry of mac has these fields."
    entry = zebra_mac(router, mac)
    if entry and all(entry.get(key) == value for key, value in wanted.items()):
        return None
    return "%s: MAC %s is %s, want %s" % (router.name, mac, entry, wanted)


def check_vtep(router, peer):
    out = router.vtysh_cmd("show evpn vni %d json" % VNI, isjson=True)
    if peer in [vtep.get("ip") for vtep in out.get("remoteVteps", [])]:
        return None
    return "%s has no VTEP %s: %s" % (router.name, peer, out)


def announced(router, mac, vtep):
    "The addresses in the routes router has of mac from vtep, None: of the MAC alone."
    out = router.vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    found = set()

    def walk(value, prefix):
        if isinstance(value, dict):
            if any(
                isinstance(hop, dict) and hop.get("ip") == vtep
                for hop in value.get("nexthops", [])
            ):
                found.add(prefix)
            for key, below in value.items():
                walk(below, key if key.startswith("[2]") else prefix)
        elif isinstance(value, list):
            for below in value:
                walk(below, prefix)

    walk(out, "")
    addresses = set()
    for prefix in found:
        if mac in prefix:
            match = re.search(r"\[(\d+\.\d+\.\d+\.\d+)\]$", prefix)
            addresses.add(match.group(1) if match else None)
    return addresses


class Host:
    "h1 with a MAC and an address of the case's own, behind r2 at first."

    def __init__(self, tgen, number):
        self.h1 = tgen.gears["h1"]
        self.mac = "02:00:00:00:01:%02x" % number
        self.address = "10.1.0.%d" % (100 + number)
        for dev in ("at-r1", "at-r2"):
            self.h1.cmd_raises("ip link set %s down" % dev)
            self.h1.cmd_raises("ip addr flush dev %s" % dev)
            self.h1.cmd_raises(
                "ip link set %s address %s addrgenmode none" % (dev, self.mac)
            )

    def plug(self, name):
        self.h1.cmd_raises("ip addr add %s/24 dev at-%s" % (self.address, name))
        self.h1.cmd_raises("ip link set at-%s up" % name)

    def unplug(self, name):
        self.h1.cmd_raises("ip link set at-%s down" % name)
        self.h1.cmd_raises("ip addr flush dev at-%s" % name)

    def talk(self):
        "An ARP request for nobody: each bridge sees the host, no VTEP answers."
        self.h1.cmd("ping -c1 -W1 %s" % NOBODY)

    def reach(self, address):
        out = self.h1.cmd("ping -c1 -W1 %s" % address)
        return None if " 0% packet loss" in out else "h1 -> %s: %s" % (address, out)


def test_the_vteps_know_each_other(tgen):
    expect(check_vtep, tgen.gears["r1"], R2_VTEP)
    expect(check_vtep, tgen.gears["r2"], R1_VTEP)


@pytest.mark.parametrize(
    "number, static, talked",
    [
        pytest.param(1, True, True, id="static-with-a-neighbor"),
        pytest.param(2, True, False, id="static-alone"),
        pytest.param(3, False, True, id="learned-with-a-neighbor"),
    ],
)
def test_host_moves_here(tgen, number, static, talked):
    """The MAC is told as local at r1 and r2 has r1's route of it, whatever r1
    had of the host while it was r2's."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    host = Host(tgen, number)

    host.plug("r2")
    if static:
        r2.cmd_raises("bridge fdb replace %s dev r2-h1 master static sticky" % host.mac)

    def known_at_r1():
        host.talk()
        want = {"type": "remote", "remoteVtep": R2_VTEP}
        if static:
            want["stickyMac"] = True
        return check_mac(r1, host.mac, **want)

    expect(known_at_r1)

    def neighbor_at_r1():
        "r1 has the host's address from its own kernel"
        r1.cmd("ping -c1 -W1 %s" % host.address)
        out = r1.vtysh_cmd(
            "show evpn arp-cache vni %d ip %s json" % (VNI, host.address), isjson=True
        )
        if out.get("type") == "local" and out.get("mac") == host.mac:
            return None
        return "r1: neighbor %s is %s" % (host.address, out)

    if talked:
        expect(neighbor_at_r1)

    host.unplug("r2")
    if static:
        r2.cmd_raises("bridge fdb del %s dev r2-h1 master" % host.mac)

    def gone_at_r1():
        entry = zebra_mac(r1, host.mac)
        return (
            "r1 has r2's MAC %s: %s" % (host.mac, entry)
            if entry and entry.get("type") == "remote"
            else None
        )

    expect(gone_at_r1)
    host.plug("r1")

    def local_at_r1():
        host.talk()
        if talked:
            error = host.reach(R1_ADDRESS)
            if error:
                return error
        return check_mac(r1, host.mac, type="local")

    expect(local_at_r1, count=20)

    def told_to_r2():
        "The MAC, and with it the address r1 knows"
        want = {None, host.address} if talked else {None}
        found = announced(r2, host.mac, R1_VTEP)
        if want <= found:
            return None
        return "r2 has routes of %s with %s, want %s" % (host.mac, found, want)

    expect(told_to_r2)
    expect(lambda: check_mac(r2, host.mac, type="remote", remoteVtep=R1_VTEP))
    host.unplug("r1")


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
