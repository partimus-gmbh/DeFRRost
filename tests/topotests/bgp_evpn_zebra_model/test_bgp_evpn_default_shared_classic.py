#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
One IP prefix route of a VRF that two sources without a BGP path publish:
default-originate and a subnet zebra gives (advertise-subnet) that is the
default prefix itself, an address with prefix length 0 on the SVI. The
route goes only when neither source publishes it any more:

- the address removed: zebra deletes its prefix, the default route of
  default-originate stays at r2;
- the address removed while zebra is stopped: the sweep after zebra's
  replay drops zebra's prefix, the default route stays at r2;
- default-originate removed while zebra still gives the prefix: the route
  stays; the address removed then: the route goes.

r1 runs a classic bgpd with advertise-all-vni: L2VNI 100 (br100 in VRF
RED, the subnet 10.10.100.0/24) with advertise-subnet (given by the first
test: the command needs RED's instance, which frr.conf makes after the
default one), L3VNI 4001 of RED with rd 65000:41, advertise ipv4 unicast
and default-originate ipv4. MARK (L3VNI 4009, rd 65000:49) is the marker:
its default route announced, seen at r2 under 65000:49 beside RED's under
65000:41, withdrawn and seen gone, so what r1 sent before is at r2 (one
session, in order). r2 is a classic VTEP without VNIs, the observer.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import add_vni, expect

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic EVPN bgpd"),
]

RED_RD = "65000:41"
MARK_RD = "65000:49"
BD_NET = "10.10.100.0"
BD_ADDR = "10.10.100.1/24"
# an address whose subnet is the default prefix
ZERO_ADDR = "10.10.200.1/0"


def build_topo(tgen):
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    add_vrf(r1, "RED", 10)
    add_vrf(r1, "MARK", 90)
    add_vni(r1, 100, "RED")
    add_vni(r1, 4001, "RED")
    add_vni(r1, 4009, "MARK")
    r1.cmd_raises("ip addr add %s dev br100" % BD_ADDR)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "default_shared_classic/%s/frr.conf" % name)
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the routers show
#


def vtysh_json(router, cmd):
    """The JSON object of cmd at router; None where the reply is no JSON
    object: no answer is no empty table, a check that reads None fails."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def rt5_rds(tgen, net, plen=24):
    """The RDs under which r2's EVPN table has r1's RT-5 of net/plen, sorted;
    None where r2's bgpd did not answer (its answer counts its prefixes,
    numPrefix)."""
    out = vtysh_json(tgen.gears["r2"], "show bgp l2vpn evpn route type prefix json")
    if out is None or "numPrefix" not in out:
        return None
    key = "[5]:[0]:[%d]:[%s]" % (plen, net)
    return sorted(
        rd for rd, entry in out.items() if isinstance(entry, dict) and key in entry
    )


def rt5_at(tgen, net, want, plen=24):
    "A check: r1's RT-5 of net is at r2 under exactly the RDs want."

    def check():
        got = rt5_rds(tgen, net, plen)
        if got is None:
            return "no answer of r2's bgpd"
        return None if got == sorted(want) else "RT-5 of %s under %s" % (net, got)

    return check


def rt5_has(tgen, net, rd, present, plen=0):
    "A check: r1's RT-5 of net is at r2 under rd, or not (other RDs aside)."

    def check():
        got = rt5_rds(tgen, net, plen)
        if got is None:
            return "no answer of r2's bgpd"
        has = rd in got
        return None if has == present else "RT-5 of %s under %s" % (net, got)

    return check


def check_session(tgen):
    out = vtysh_json(tgen.gears["r2"], "show bgp neighbors 10.0.0.1 json") or {}
    state = out.get("10.0.0.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def red_default(r1, on):
    out = r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65000 vrf RED\naddress-family l2vpn evpn\n"
        "%sdefault-originate ipv4\n" % ("" if on else "no ")
    )
    assert "%" not in out, "default-originate refused: %s" % out


def mark_default(r1, on):
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65000 vrf MARK\naddress-family l2vpn evpn\n"
        "%sdefault-originate ipv4\n" % ("" if on else "no ")
    )


def marker(tgen):
    """MARK's default route announced, seen at r2, withdrawn, seen gone:
    what r1 sent before is at r2."""
    r1 = tgen.gears["r1"]
    mark_default(r1, True)
    expect(rt5_has(tgen, "0.0.0.0", MARK_RD, True), count=90)
    mark_default(r1, False)
    expect(rt5_has(tgen, "0.0.0.0", MARK_RD, False), count=90)


def bgpd_log(r1):
    return r1.run("cat %s/bgpd.log" % r1.gearlogdir)


def logged(r1, at, text):
    "A check: r1's bgpd logged text after offset at."

    def check():
        return None if text in bgpd_log(r1)[at:] else "bgpd did not log %s" % text

    return check


ZEBRA_ADD = "Recv prefix 0.0.0.0/0 ADD on vrf RED"
ZEBRA_DEL = "Recv prefix 0.0.0.0/0 DEL on vrf RED"


def zero_addr(tgen, on):
    """ZERO_ADDR added to br100 (zebra gives RED the default prefix) or
    removed (zebra deletes it); bgpd has zebra's message."""
    r1 = tgen.gears["r1"]
    at = len(bgpd_log(r1))
    r1.cmd_raises("ip addr %s %s dev br100" % ("add" if on else "del", ZERO_ADDR))
    expect(logged(r1, at, ZEBRA_ADD if on else ZEBRA_DEL), count=30)


def assert_red_default(tgen, present, what):
    "After a marker: RED's default route is at r2, or not."
    marker(tgen)
    result = rt5_has(tgen, "0.0.0.0", RED_RD, present)()
    assert result is None, "%s: %s" % (what, result)


#
# the tests
#


def test_subnet_and_default_route(tgen):
    """advertise-subnet of VNI 100, given once RED's instance exists (the
    command needs the tenant's instance): br100's subnet and RED's default
    route at r2 under RED's RD."""
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
        "vni 100\nadvertise-subnet\n"
    )
    assert "%" not in out, "advertise-subnet refused: %s" % out
    expect(check_session, tgen, count=90)
    expect(rt5_at(tgen, BD_NET, [RED_RD]), count=90)
    expect(rt5_at(tgen, "0.0.0.0", [RED_RD], 0))


def test_zebra_deletes_its_default_prefix(tgen):
    """The address of prefix length 0 added and removed: zebra gives RED
    the default prefix and deletes it; default-originate still publishes
    the route, it stays at r2."""
    zero_addr(tgen, True)
    zero_addr(tgen, False)
    assert_red_default(tgen, True, "zebra's delete withdrew default-originate's route")


def test_sweep_drops_zebra_default_prefix(tgen):
    """The address added, zebra stopped, the address removed, zebra
    started: the sweep after the replay drops zebra's default prefix;
    default-originate still publishes the route, it stays at r2."""
    r1 = tgen.gears["r1"]
    zero_addr(tgen, True)
    at = len(bgpd_log(r1))
    r1.net.killRouterDaemons(["zebra"])
    r1.cmd_raises("ip addr del %s dev br100" % ZERO_ADDR)
    error = r1.net.startRouterDaemons(["zebra"])
    assert not error, "starting zebra: %s" % error
    expect(check_session, tgen, count=90)
    expect(logged(r1, at, "prefix 0.0.0.0/0 gone with the old zebra"), count=90)
    expect(rt5_at(tgen, BD_NET, [RED_RD]), count=90)
    assert_red_default(tgen, True, "the sweep withdrew default-originate's route")


def test_default_originate_removed_while_zebra_gives_the_prefix(tgen):
    """default-originate removed while zebra gives the default prefix: the
    route stays at r2. The address removed then: the route goes. Both
    given back: the route is at r2 again."""
    r1 = tgen.gears["r1"]
    zero_addr(tgen, True)
    red_default(r1, False)
    assert_red_default(tgen, True, "no default-originate withdrew zebra's prefix")
    zero_addr(tgen, False)
    expect(rt5_has(tgen, "0.0.0.0", RED_RD, False), count=90)
    red_default(r1, True)
    expect(rt5_has(tgen, "0.0.0.0", RED_RD, True), count=90)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
