#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a new zebra has to know before it tells bgpd of a bridge domain.

r1 and r2 are the VTEPs of test_zebra_evpn_without_bgpd.py: the domain dc and
the bridge domain bd100 of the tenant RED.

- the configuration: mgmtd is stopped between the configuration it sends a new
  zebra and its word that this was all. The VXLAN device of bd100 comes, goes
  down and up meanwhile. zebra has the instance, and bgpd is told of it only
  when mgmtd goes on;
- the gateway: bd100 gets an anycast gateway, and the kernel has a neighbor
  that gives the gateway's address to a host. A new zebra without a bgpd takes
  the address as the gateway's, and the first bgpd announces the gateway, and
  the host by its MAC alone.
"""

import os
import signal
import sys

import pytest
from lib import topotest
from lib.mgmt_apply_order import HOLD, RELEASE, apply_state, held, hook
from lib.mgmt_edit import backend_init_held, edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import LO, MODULE, ROOT, add_vni, expect

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

L3VNI = 4001
GATEWAY = "10.1.1.1"
GATEWAY_MAC = "02:00:00:00:00:fe"
HOST_MAC = "02:00:00:00:01:64"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("ip link add RED type vrf table 1010")
        router.cmd_raises("ip link set RED up")
        for vni in (L3VNI, 100):
            add_vni(router, vni, "RED")
        router.cmd_raises("ip addr add 10.1.1.%s/24 dev br100" % name[1:])
        router.load_frr_config(
            os.path.join(CWD, "without_bgpd", name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def start(router, daemon):
    error = router.net.startRouterDaemons([daemon], replay_config=False)
    assert error == "", "starting %s: %s" % (daemon, error)


def of_zebra(router, cmd):
    "The JSON answer of zebra alone: mgmtd may be stopped."
    return router.vtysh_cmd(cmd, isjson=True, daemon="zebra")


def check_bd100(router, **want):
    "zebra's instance of bd100 in show evpn domain has what want says."
    out = of_zebra(router, "show evpn domain json")
    for instance in out.get("instances", []):
        if instance.get("kind") == "L2" and instance.get("entry") == "bd100":
            return topotest.json_cmp(instance, want)
    return "bd100 is not shown: %s" % out


def macip_routes(tgen):
    "The MAC/IP routes r2 has from r1, as (MAC, address), the address None without one."
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type macip json", isjson=True
    )
    routes = set()
    for rd, entry in out.items():
        if not isinstance(entry, dict) or not rd.startswith(LO["r1"] + ":"):
            continue
        for prefix in entry:
            if prefix.startswith("[2]"):
                parts = [p.strip("[]") for p in prefix.split("]:[")]
                routes.add((parts[3], parts[5] if len(parts) > 5 else None))
    return routes


def check_multicast_route(tgen):
    "r2 has the multicast route of VNI 100 from r1."
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type multicast json", isjson=True
    )
    got = [
        prefix
        for rd, entry in out.items()
        if isinstance(entry, dict) and rd.startswith(LO["r1"] + ":")
        for prefix in entry
        if prefix.startswith("[3]")
    ]
    return None if got else "r2 has no multicast route from r1: %s" % out


def device_again(router):
    "The VXLAN device of VNI 100 goes, comes again and is then down and up once."
    dev = "vxlan100"
    router.cmd_raises("ip link del %s" % dev)
    expect(check_bd100, router, state="pending", reason="no-vxlan-device")
    router.cmd_raises(
        "ip link add %s type vxlan id 100 dstport 4789 local %s nolearning"
        % (dev, LO[router.name])
    )
    router.cmd_raises("ip link set %s master br100 addrgenmode none" % dev)
    router.cmd_raises("ip link set %s up" % dev)
    expect(check_bd100, router, state="live")
    router.cmd_raises("ip link set %s down" % dev)
    expect(check_bd100, router, state="pending", reason="vxlan-device-down")
    router.cmd_raises("ip link set %s up" % dev)
    expect(check_bd100, router, state="live")


def test_device_before_the_configuration_is_whole(tgen):
    "No event of a device tells bgpd of bd100 before zebra has its whole configuration."
    r1 = tgen.gears["r1"]
    expect(check_multicast_route, tgen)
    r1.net.killRouterDaemons(["zebra"])
    mgmtd = r1.claim_locked_pidfile("/var/run/frr/mgmtd.pid")
    assert mgmtd is not None, "mgmtd does not run on r1"
    try:
        with backend_init_held(r1):
            start(r1, "zebra")
            hook(r1, "zebra", HOLD)
        # mgmtd waits for zebra's answer to the configuration
        expect(held, r1, "zebra")
        assert mgmtd.signal(signal.SIGSTOP), "mgmtd on r1 exited"
        hook(r1, "zebra", RELEASE)
        device_again(r1)
        assert not apply_state(r1, "zebra").get("initialConfig")
        wrong = check_bd100(r1, state="live", readyForBgp=False)
        assert wrong is None, wrong
    finally:
        continued = mgmtd.signal(signal.SIGCONT)
        mgmtd.close()
    assert continued, "mgmtd on r1 exited while it was stopped"
    expect(check_bd100, r1, state="live", readyForBgp=True)
    expect(check_multicast_route, tgen)


def check_neighbor(router, want):
    "zebra's neighbor of the gateway's address has what want says."
    out = of_zebra(router, "show evpn arp-cache vni 100 json")
    neighbor = out.get(GATEWAY)
    return topotest.json_cmp(neighbor or {}, want) and "%s, not %s" % (out, want)


def check_host(router):
    "zebra has the host as a local MAC."
    out = of_zebra(router, "show evpn mac vni 100 json")
    return topotest.json_cmp(out.get("macs", {}).get(HOST_MAC) or {}, {"type": "local"})


def check_gateway_routes(tgen):
    "r2 has the gateway and the host's MAC, and no route that gives the address to the host."
    routes = macip_routes(tgen)
    if {(GATEWAY_MAC, GATEWAY), (HOST_MAC, None)} <= routes:
        return None
    return "r2 has from r1 %s" % sorted(routes, key=str)


def test_gateway_before_the_first_bgpd(tgen):
    "The gateway's address is no host's, also where zebra reads the kernel without a bgpd."
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link set br100 address %s" % GATEWAY_MAC)
    r1.cmd_raises("ip link add h100 type dummy")
    r1.cmd_raises("ip link set h100 master br100 addrgenmode none")
    r1.cmd_raises("ip link set h100 up")
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.killRouterDaemons(["zebra"])
    irb = {
        "unsolicited-neighbor-learning": "enable",
        "anycast": [{"name": "gw", "mac": GATEWAY_MAC, "ipv4": [GATEWAY]}],
    }
    edit_ok(r1, "merge", ROOT, {MODULE: {"vpls": [{"name": "bd100", "irb": irb}]}})
    r1.cmd_raises("bridge fdb add %s dev h100 master static" % HOST_MAC)
    r1.cmd_raises(
        "ip neigh replace %s lladdr %s dev br100 nud permanent" % (GATEWAY, HOST_MAC)
    )
    start(r1, "zebra")
    expect(check_host, r1)
    expect(check_neighbor, r1, {"type": "local", "mac": GATEWAY_MAC, "irb": True})
    start(r1, "bgpd")
    expect(check_gateway_routes, tgen)
    assert (HOST_MAC, GATEWAY) not in macip_routes(tgen)
    wrong = check_neighbor(r1, {"mac": GATEWAY_MAC, "irb": True})
    assert wrong is None, wrong


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
