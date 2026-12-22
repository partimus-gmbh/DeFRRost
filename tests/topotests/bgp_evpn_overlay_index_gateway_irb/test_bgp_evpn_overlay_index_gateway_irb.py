#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_evpn_overlay_index_gateway_irb.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by Google LLC
#

"""
test_bgp_evpn_overlay_index_gateway_irb.py: Resolve the gateway IP overlay
index (RFC 9136) of an EVPN type-5 route in a symmetric IRB fabric.

                        +------+
                        |  r1  |  exports 100.0.0.21/32 and 100::21/128
                        +--+---+  as type-5 routes with gateway IP h2
                           |
          s1  -------------+-------------
                   |               |
                +--+---+        +--+---+
                |  r2  |        |  r3  |
                +--+---+        +------+
                   |
                +--+---+
                |  h2  |  10.20.0.5, 2001:db8:20::5
                +------+

r1, r2 and r3 are VTEPs sharing L2VNI 100 (br100, 10.20.0.0/24) and L3VNI
2234 in vrf-blue. r1 and r3 are in AS 65000, r2 in AS 65002: r2 gets the
type-5 routes over eBGP, r3 over iBGP. h2 is attached to r2. r1 exports a
route whose nexthop is h2 as an EVPN type-5 route carrying h2's address as
gateway IP. r2 and r3 have "enable-resolve-overlay-index".

- r2 learns h2 locally: the gateway's MAC/IP is a local type-2 route and
  the gateway resolves over the L2VNI SVI.
- r3 learns h2 from r2's type-2 route, which carries the L3VNI, so r3 has a
  host route to h2 over the L3VNI SVI (symmetric IRB) and the gateway
  resolves over that SVI. Once r2 stops advertising the L3VNI with its
  type-2 routes, the gateway resolves over the L2VNI SVI on r3 as well.

Both must accept the type-5 route and install it through h2, also when
"enable-resolve-overlay-index" is configured after the routes exist.

r2 and r3 send their routes to an FPM listener. The route through h2 must
reach it with the encapsulation of the route that resolves the gateway:
none on r2, where h2 is a local host, and the L3VNI on r3, where h2 is
behind r2. The L3VNI is 2234 because bit 1 of its low
octet is set: that is the bit bgp_is_valid_label() checks, so an EVPN
label holding this VNI also looks like a valid MPLS label.

r1, r2 and r3 run bgpd --model: BGP and EVPN are the YANG section of their
frr.conf, vrf-blue is the tenant with the L3VNI and VNI 100 its bridge
domain bd100. A BGP or EVPN change of a test is a commit of the tree.
"""

import os
import platform
import re
import sys
import time
from functools import partial

import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.route_watch import RouteWatch
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.fpm, pytest.mark.mgmtd]

LEAVES = ["r1", "r2", "r3"]
VRF = "vrf-blue"
MODULE = "frr-services:services"
SERVICES = "/" + MODULE
TENANT = "/frr-vrf:vrf[name='{}']".format(VRF)
L2VNI_SVI = "br100"
L3VNI = 2234
L3VNI_SVI = "br{}".format(L3VNI)
# r2's VTEP address
R2_VTEP = "10.100.0.2"
# Routers whose zebra sends its routes to an FPM listener
FPM_ROUTERS = ["r2", "r3"]
HOST_MAC = "1a:2b:3c:4d:5e:05"
# (afi, prefix exported by r1, gateway IP = h2, r2's SVI address)
ROUTES = [
    ("ip", "100.0.0.21/32", "10.20.0.5", "10.20.0.2"),
    ("ipv6", "100::21/128", "2001:db8:20::5", "2001:db8:20::2"),
]


def build_topo(tgen):
    "Build function"

    for rname in LEAVES + ["h2"]:
        tgen.add_router(rname)

    switch = tgen.add_switch("s1")
    for rname in LEAVES:
        switch.add_link(tgen.gears[rname])

    tgen.add_link(tgen.gears["r2"], tgen.gears["h2"], "r2-eth1", "h2-eth0")


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    krel = platform.release()
    if topotest.version_cmp(krel, "4.18") < 0:
        logger.info("EVPN tests need kernel 4.18, have {}".format(krel))
        return pytest.skip("Skipping EVPN gateway IP test. Kernel not supported")

    for idx, rname in enumerate(LEAVES, start=1):
        tgen.net[rname].cmd_raises(
            """
ip link add {vrf} type vrf table 10
ip link set dev {vrf} up
ip link add br100 address 52:54:00:00:0{n}:64 type bridge stp_state 0
ip link set dev br100 master {vrf}
ip addr add 10.20.0.{n}/24 dev br100
ip -6 addr add 2001:db8:20::{n}/64 dev br100 nodad
ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.100.0.{n} nolearning
ip link set dev vxlan100 master br100
ip link set dev br100 up
ip link set dev vxlan100 up
ip link add br{l3vni} address 52:54:00:00:0{n}:ba type bridge stp_state 0
ip link set dev br{l3vni} master {vrf}
ip link add vxlan{l3vni} type vxlan id {l3vni} dstport 4789 local 10.100.0.{n} nolearning
ip link set dev vxlan{l3vni} master br{l3vni}
ip link set dev br{l3vni} up
ip link set dev vxlan{l3vni} up
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1
""".format(
                vrf=VRF, n=idx, l3vni=L3VNI
            )
        )

    # Keep the neighbor entries of r2 and h2 for each other reachable for
    # the whole test: an update of r2's entry for h2, such as one h2's ARP
    # or ND refresh causes, makes zebra send the local MAC/IP to bgpd again,
    # which would re-resolve the gateways behind the test's back.
    tgen.net["r2"].cmd_raises(
        """
ip link set dev r2-eth1 master br100
ip link set dev r2-eth1 up
sysctl -w net.ipv4.neigh.br100.base_reachable_time_ms=3600000
sysctl -w net.ipv6.neigh.br100.base_reachable_time_ms=3600000
"""
    )
    tgen.net["h2"].cmd_raises(
        """
ip link set dev h2-eth0 down
ip link set dev h2-eth0 address {}
ip link set dev h2-eth0 up
sysctl -w net.ipv4.neigh.h2-eth0.base_reachable_time_ms=3600000
sysctl -w net.ipv6.neigh.h2-eth0.base_reachable_time_ms=3600000
""".format(
            HOST_MAC
        )
    )

    for rname, router in tgen.routers().items():
        logger.info("Loading router %s" % rname)
        if rname in FPM_ROUTERS:
            # zebra sends its routes to an FPM listener, which logs every
            # message it receives.
            router.load_frr_config(
                extra_daemons=[
                    ("zebra", "-M dplane_fpm_nl"),
                    ("fpm_listener", "-o {}".format(_fpm_log_path(router))),
                    ("bgpd", "--model"),
                ]
            )
        elif rname in LEAVES:
            router.load_frr_config(extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config()

    tgen.start_router()

    # Send the routes with their nexthops inline rather than as nexthop
    # groups, so that each route message carries the nexthop encapsulation.
    for rname in FPM_ROUTERS:
        edit_ok(
            tgen.gears[rname],
            "merge",
            "/frr-router:router",
            {
                "frr-router:router": {
                    "fpm": {
                        "server": {"address": "127.0.0.1"},
                        "use-next-hop-groups": False,
                    }
                }
            },
        )


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def _fpm_log_path(router):
    "Path of the file the FPM listener logs the messages it receives to."
    return os.path.join(router.gearlogdir, "fpm_listener_messages.log")


def _fpm_last_route_message(router, prefix):
    """
    Return the last route message the FPM listener received for ``prefix``,
    or None. It reads "New route <prefix>, ..." or "Del route <prefix>, ..."
    followed by one line per nexthop, "<gateway> via interface <ifindex>",
    which goes on with ", Encap Type: <type> Vxlan vni <vni>" when the
    nexthop has an encapsulation (see netlink_msg_ctx_snprint() in
    zebra/fpm_listener.c).
    """
    try:
        with open(_fpm_log_path(router), "r") as f:
            log = f.read()
    except FileNotFoundError:
        return None

    messages = re.findall(
        r"^\[[^\]]*\] ((?:New|Del) route {}, .*?)(?=^\[|\Z)".format(re.escape(prefix)),
        log,
        re.MULTILINE | re.DOTALL,
    )
    return messages[-1].strip() if messages else None


def _ifindex(router, ifname):
    "ifindex of ``ifname`` on ``router``."
    return int(router.cmd("cat /sys/class/net/{}/ifindex".format(ifname)).strip())


def _check_fpm_route(router, prefix, nexthop):
    """
    Check that the last FPM message for ``prefix`` installs it with the
    single nexthop line ``nexthop``. Returns None on success, otherwise the
    message.
    """
    message = _fpm_last_route_message(router, prefix)
    if message is None:
        return "FPM listener received no message for {}".format(prefix)

    lines = message.splitlines()
    nexthops = sorted(set(line.strip() for line in lines[1:]))
    if not lines[0].startswith("New route") or nexthops != [nexthop]:
        return "FPM message for {} is not an install via '{}': {}".format(
            prefix, nexthop, message
        )
    return None


def _learn_host(tgen):
    """
    Have h2 talk to r2 so that r2 learns h2's MAC and IPs as local
    neighbors and advertises them in type-2 routes.
    """
    h2 = tgen.net["h2"]
    for afi, _, _, r2_svi in ROUTES:
        ping = "ping" if afi == "ip" else "ping -6"
        h2.cmd("{} -c 3 -i 0.2 -W 1 {}".format(ping, r2_svi))


def _check_host_macip(router, ip, local, vni=100):
    "Check that ``router`` has an EVPN type-2 route for ``ip`` in ``vni``."
    output = router.vtysh_cmd(
        "show bgp l2vpn evpn route vni {} mac {} ip {} json".format(vni, HOST_MAC, ip),
        isjson=True,
    )
    paths = [path for paths in output.get("paths", []) for path in paths]
    if not paths:
        return "no type-2 route for {}".format(ip)
    if local and not any(path.get("local") for path in paths):
        return "type-2 route for {} is not local: {}".format(ip, paths)
    if not local and any(path.get("local") for path in paths):
        return "type-2 route for {} is local: {}".format(ip, paths)
    return None


def _check_gateway_route(router, afi, prefix, gateway, ifname):
    """
    Check that ``router`` has a valid best BGP path for ``prefix`` in vrf-blue
    with nexthop ``gateway``, and that zebra installed it through
    ``gateway`` out of ``ifname``.
    """
    afi_bgp = "ipv4" if afi == "ip" else "ipv6"
    expected = {"paths": [{"valid": True, "bestpath": {"overall": True}}]}
    result = topotest.router_json_cmp(
        router,
        "show bgp vrf {} {} unicast {} json".format(VRF, afi_bgp, prefix),
        expected,
    )
    if result is not None:
        return "BGP path for {} is not valid: {}".format(prefix, result)

    output = router.vtysh_cmd(
        "show {} route vrf {} {} json".format(afi, VRF, prefix), isjson=True
    )
    entries = output.get(prefix, [])
    for entry in entries:
        if not (entry.get("protocol") == "bgp" and entry.get("installed")):
            continue
        nexthops = entry.get("nexthops", [])
        if not any(nh.get("ip") == gateway and nh.get("active") for nh in nexthops):
            continue
        if any(
            nh.get("interfaceName") == ifname and nh.get("active") for nh in nexthops
        ):
            return None
    return "{} is not installed via {} on {}: {}".format(
        prefix, gateway, ifname, entries
    )


def _check_gateway_route_invalid(router, afi, prefix):
    "Check that ``router`` has no valid path, and no route, for ``prefix``."
    afi_bgp = "ipv4" if afi == "ip" else "ipv6"
    output = router.vtysh_cmd(
        "show bgp vrf {} {} unicast {} json".format(VRF, afi_bgp, prefix),
        isjson=True,
    )
    if any(path.get("valid") for path in output.get("paths", [])):
        return "BGP path for {} is still valid: {}".format(prefix, output)

    output = router.vtysh_cmd(
        "show {} route vrf {} {} json".format(afi, VRF, prefix), isjson=True
    )
    if output.get(prefix):
        return "{} is still installed: {}".format(prefix, output)
    return None


def _no_host_route(router, afi, host_prefix):
    "None when ``router`` has no route to host_prefix in vrf-blue."
    # With the FPM, zebra keeps the route node for a while after its
    # last route is gone, and shows it with an empty list.
    output = router.vtysh_cmd(
        "show {} route vrf {} {} json".format(afi, VRF, host_prefix), isjson=True
    )
    return output.get(host_prefix) or None


def _check_type5_received(router, prefix, gateway):
    """
    Check that ``router`` imported the type-5 route into vrf-blue with
    ``gateway`` as nexthop, which is where the gateway IP overlay index goes.
    """
    expected = {"paths": [{"nexthops": [{"ip": gateway}]}]}
    afi_bgp = "ipv4" if ":" not in prefix else "ipv6"
    return topotest.router_json_cmp(
        router,
        "show bgp vrf {} {} unicast {} json".format(VRF, afi_bgp, prefix),
        expected,
    )


def _tenant_commit(router, l3vpn):
    "Merge vrf entry, the frr-services:l3vpn block of vrf-blue, into router's tree."
    entry = {"name": VRF, "frr-services:l3vpn": l3vpn}
    edit_ok(router, "merge", TENANT, {"frr-vrf:vrf": [entry]})


def _bridge_domain_commit(router, name, evpn):
    "Merge evpn into the domain entry of vrf-blue's bridge domain name."
    vpls = {"name": name, "vrf": VRF, "domain": [{"name": "dc", "evpn": evpn}]}
    edit_ok(router, "merge", SERVICES, {MODULE: {"vpls": [vpls]}})


def _advertise_subnet(router, enable):
    """advertise-subnet-prefix-route of bd100 enable, or removed (classic:
    advertise-subnet of VNI 100, or its no form)."""
    if enable:
        _bridge_domain_commit(
            router, "bd100", {"vni": 100, "advertise-subnet-prefix-route": "enable"}
        )
    else:
        edit_ok(
            router,
            "remove",
            SERVICES
            + "/vpls[name='bd100']/domain[name='dc']/evpn/advertise-subnet-prefix-route",
        )


def test_the_configuration_loads():
    "frr.conf, its YANG section with the BGP and EVPN tree included, loaded without a refusal."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in LEAVES:
        config_loads_ok(tgen.gears[rname])


def test_bgp_convergence():
    "Wait for the EVPN sessions and for r2 to learn h2."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in LEAVES:
        router = tgen.gears[rname]
        peers = {
            "10.0.0.{}".format(n): {"state": "Established"}
            for n in range(1, 4)
            if "r{}".format(n) != rname
        }
        test_func = partial(
            topotest.router_json_cmp,
            router,
            "show bgp l2vpn evpn summary json",
            {"peers": peers},
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{} EVPN sessions did not come up: {}".format(
            rname, result
        )

    def _learned():
        _learn_host(tgen)
        for _, _, gateway, _ in ROUTES:
            result = _check_host_macip(tgen.gears["r2"], gateway, local=True)
            if result is None:
                result = _check_host_macip(tgen.gears["r3"], gateway, local=False)
            if result is not None:
                return result
        return None

    _, result = topotest.run_and_expect(_learned, None, count=30, wait=1)
    assert result is None, "h2 was not learned in EVPN: {}".format(result)

    for rname in ["r2", "r3"]:
        for _, prefix, gateway, _ in ROUTES:
            test_func = partial(
                _check_type5_received, tgen.gears[rname], prefix, gateway
            )
            _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
            assert result is None, "{} did not get {} with gateway IP {}: {}".format(
                rname, prefix, gateway, result
            )


def test_gateway_ip_local_host():
    """
    On r2 the gateway is a locally attached host: its MAC/IP is a local
    type-2 route. The type-5 route must resolve and be installed through
    the host on the L2VNI SVI.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    for afi, prefix, gateway, _ in ROUTES:
        test_func = partial(_check_gateway_route, r2, afi, prefix, gateway, L2VNI_SVI)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r2: {}".format(result)


def test_gateway_ip_local_host_fpm():
    """
    On r2 the route through the local gateway reaches the FPM as a plain
    nexthop on the L2VNI SVI: the gateway is a host on this VTEP, so there
    is no VXLAN encapsulation, and no MPLS one made up from the VNI either.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    for _, prefix, gateway, _ in ROUTES:
        nexthop = "{} via interface {}".format(gateway, _ifindex(r2, L2VNI_SVI))
        test_func = partial(_check_fpm_route, r2, prefix, nexthop)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r2: {}".format(result)


def test_gateway_ip_symmetric_irb_host():
    """
    On r3 the gateway is a remote host reached through its symmetric IRB
    host route on the L3VNI SVI. The type-5 route must resolve and be
    installed through that host route.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]
    for afi, prefix, gateway, _ in ROUTES:
        host_prefix = "{}/{}".format(gateway, 32 if afi == "ip" else 128)
        expected = {
            host_prefix: [
                {
                    "protocol": "bgp",
                    "installed": True,
                    "nexthops": [{"interfaceName": L3VNI_SVI, "active": True}],
                }
            ]
        }
        test_func = partial(
            topotest.router_json_cmp,
            r3,
            "show {} route vrf {} {} json".format(afi, VRF, host_prefix),
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r3 has no host route to {} on {}: {}".format(
            gateway, L3VNI_SVI, result
        )

        test_func = partial(_check_gateway_route, r3, afi, prefix, gateway, L3VNI_SVI)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r3: {}".format(result)


def test_gateway_ip_symmetric_irb_host_fpm():
    """
    On r3 the route through the remote gateway reaches the FPM with the
    encapsulation of the gateway's host route: r2's VTEP on the L3VNI SVI
    and the L3VNI.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]
    for afi, prefix, _, _ in ROUTES:
        # An IPv6 route has the IPv4 VTEP as an IPv4-mapped IPv6 nexthop.
        vtep = R2_VTEP if afi == "ip" else "::ffff:" + R2_VTEP
        nexthop = "{} via interface {}, Encap Type: 100 Vxlan vni {}".format(
            vtep, _ifindex(r3, L3VNI_SVI), L3VNI
        )
        test_func = partial(_check_fpm_route, r3, prefix, nexthop)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r3: {}".format(result)


def test_gateway_ip_strip_symmetric():
    """
    With the MAC/IP routes it receives stripped (rt2-irb-model receive
    strip-symmetric) r3 has no host route to h2, and the type-5 routes
    resolve over the L2VNI SVI, r2 sending what it sent before. With
    accept-symmetric they resolve over the L3VNI SVI again. A type-5 route
    is in the kernel all the time: its change replaces it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]
    watch = RouteWatch(r3)
    for receive, svi in (
        ("strip-symmetric", L2VNI_SVI),
        ("accept-symmetric", L3VNI_SVI),
    ):
        _tenant_commit(
            r3,
            {
                "domain": [
                    {"name": "dc", "evpn": {"rt2-irb-model": {"receive": receive}}}
                ]
            },
        )
        for afi, prefix, gateway, _ in ROUTES:
            if receive == "strip-symmetric":
                host_prefix = "{}/{}".format(gateway, 32 if afi == "ip" else 128)
                test_func = partial(_no_host_route, r3, afi, host_prefix)
                _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
                assert result is None, "r3 still has a host route to {}: {}".format(
                    gateway, result
                )
            test_func = partial(_check_gateway_route, r3, afi, prefix, gateway, svi)
            _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
            assert result is None, "r3 with {}: {}".format(receive, result)
            result = _check_host_macip(r3, gateway, local=False)
            assert result is None, "r3 with {}: {}".format(receive, result)

    for _, prefix, _, _ in ROUTES:
        changes = watch.changes(prefix.split("/")[0])
        logger.info("r3's kernel on %s: %s", prefix, changes)
        gone = [line for line in changes if line.startswith("Deleted")]
        assert changes and not gone, "r3: {} went away: {}".format(prefix, changes)
    watch.stop()


def test_gateway_ip_resolve_enabled_late():
    """
    Removing "enable-resolve-overlay-index" from r2 and r3 makes them stop
    using the type-5 routes. Configuring it again, now that the routes and
    h2's MAC/IP routes exist, must resolve the gateways again, including
    r2's local one.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _resolve_overlay_index(router, enable):
        """resolve-gateway-ip of the domain enable, or removed (classic:
        enable-resolve-overlay-index, or its no form)."""
        if enable:
            evpn = {"resolve-gateway-ip": "enable"}
            edit_ok(
                router,
                "merge",
                SERVICES,
                {MODULE: {"domain": [{"name": "dc", "evpn": evpn}]}},
            )
        else:
            edit_ok(
                router,
                "remove",
                SERVICES + "/domain[name='dc']/evpn/resolve-gateway-ip",
            )

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    # Let r2's neighbor entries for h2 settle in REACHABLE first: their last
    # state change sends the local MAC/IP routes again (see setup_module()).
    def _neighbors_reachable():
        for _, _, gateway, _ in ROUTES:
            neigh = tgen.net["r2"].cmd(
                "ip neigh show {} dev {}".format(gateway, L2VNI_SVI)
            )
            if "REACHABLE" not in neigh:
                return "{}: {}".format(gateway, neigh.strip())
        return None

    _, result = topotest.run_and_expect(_neighbors_reachable, None, count=30, wait=1)
    assert result is None, "r2's neighbor entry for h2 is not reachable: {}".format(
        result
    )
    # ... and give zebra and bgpd time to process that last update.
    time.sleep(2)

    for router in [r2, r3]:
        _resolve_overlay_index(router, False)

    for router in [r2, r3]:
        for afi, prefix, _, _ in ROUTES:
            test_func = partial(_check_gateway_route_invalid, router, afi, prefix)
            _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
            assert result is None, "{}: {}".format(router.name, result)

    for router in [r2, r3]:
        _resolve_overlay_index(router, True)

    for router, ifname in [(r2, L2VNI_SVI), (r3, L3VNI_SVI)]:
        for afi, prefix, gateway, _ in ROUTES:
            test_func = partial(
                _check_gateway_route, router, afi, prefix, gateway, ifname
            )
            _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
            assert result is None, "{}: {}".format(router.name, result)


def test_gateway_ip_host_withdrawn():
    """
    When r2 forgets h2, the gateway is no longer a known host on r2 or on r3
    and both must stop using the type-5 routes. When r2 learns h2 again,
    both must use them again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    for _, _, gateway, _ in ROUTES:
        tgen.net["r2"].cmd_raises("ip neigh del {} dev {}".format(gateway, L2VNI_SVI))

    for router in [r2, r3]:
        for afi, prefix, _, _ in ROUTES:
            test_func = partial(_check_gateway_route_invalid, router, afi, prefix)
            _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
            assert result is None, "{}: {}".format(router.name, result)

    def _relearned():
        _learn_host(tgen)
        for _, _, gateway, _ in ROUTES:
            result = _check_host_macip(r2, gateway, local=True)
            if result is not None:
                return result
        return None

    _, result = topotest.run_and_expect(_relearned, None, count=30, wait=1)
    assert result is None, "r2 did not learn h2 again: {}".format(result)

    for router, ifname in [(r2, L2VNI_SVI), (r3, L3VNI_SVI)]:
        for afi, prefix, gateway, _ in ROUTES:
            test_func = partial(
                _check_gateway_route, router, afi, prefix, gateway, ifname
            )
            _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
            assert result is None, "{}: {}".format(router.name, result)


def test_gateway_ip_known_in_another_evi():
    """
    Over the L3VNI SVI, a MAC/IP route in any EVI of the VRF resolves the
    gateway. Have r2 advertise h2's addresses in a second L2VNI, 200, and
    then take r3's VNI 200 out of vrf-blue: VNI 100 still knows h2, so r3
    must keep using the type-5 routes.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    for n, rname in [(2, "r2"), (3, "r3")]:
        tgen.net[rname].cmd_raises(
            """
ip link add br200 address 52:54:00:00:0{n}:c8 type bridge stp_state 0
ip link set dev br200 master {vrf}
ip link add vxlan200 type vxlan id 200 dstport 4789 local 10.100.0.{n} nolearning
ip link set dev vxlan200 master br200
ip link set dev br200 up
ip link set dev vxlan200 up
""".format(
                vrf=VRF, n=n
            )
        )
        # classic: vni 200 with route-target import and export 65000:200,
        # where advertise-all-vni had VNI 200 in EVPN already: with the model
        # the bridge domain bd200 of vrf-blue declares it
        rt = {"as2": [{"global-admin": 65000, "local-admin": 200}]}
        _bridge_domain_commit(
            tgen.gears[rname],
            "bd200",
            {"vni": 200, "route-target": {"import": rt, "export": rt}},
        )

    # On r2, h2's MAC is a static entry on a port that only holds it, and
    # h2's addresses are permanent neighbors on VNI 200's SVI, so that r2
    # advertises them in VNI 200 as well.
    cmds = [
        "ip link add dummy200 type dummy",
        "ip link set dev dummy200 master br200",
        "ip link set dev dummy200 up",
        "bridge fdb replace {} dev dummy200 master static".format(HOST_MAC),
    ]
    for _, _, gateway, _ in ROUTES:
        cmds.append(
            "ip neigh replace {} lladdr {} dev br200 nud permanent".format(
                gateway, HOST_MAC
            )
        )
    tgen.net["r2"].cmd_raises("\n".join(cmds))

    def _known_in_vni_200():
        for _, _, gateway, _ in ROUTES:
            result = _check_host_macip(r3, gateway, local=False, vni=200)
            if result is not None:
                return result
        return None

    _, result = topotest.run_and_expect(_known_in_vni_200, None, count=30, wait=1)
    assert result is None, "r3 did not learn h2 in VNI 200: {}".format(result)

    for afi, prefix, gateway, _ in ROUTES:
        test_func = partial(_check_gateway_route, r3, afi, prefix, gateway, L3VNI_SVI)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r3: {}".format(result)

    tgen.net["r3"].cmd_raises("ip link set dev br200 nomaster")

    # A bridge domain belongs to its tenant: with its SVI out of the
    # tenant's VRF, the model does not publish it (the reason "wrong VRF"),
    # where classic moves the VNI to the default VRF. Either way VNI 200
    # and its routes leave vrf-blue.
    def _left_vrf():
        output = r3.vtysh_cmd("show bgp l2vpn evpn vni 200 json", isjson=True)
        return None if output.get("modelReason") == "wrong VRF" else output

    _, result = topotest.run_and_expect(_left_vrf, None, count=30, wait=1)
    assert result is None, "r3's VNI 200 did not leave {}: {}".format(VRF, result)

    # Nothing re-resolves a gateway that was wrongly unresolved, so give it
    # a moment to go wrong before checking.
    time.sleep(2)
    for afi, prefix, gateway, _ in ROUTES:
        result = _check_gateway_route(r3, afi, prefix, gateway, L3VNI_SVI)
        assert result is None, "r3: {}".format(result)

    for rname in ["r2", "r3"]:
        # classic: no vni 200
        edit_ok(tgen.gears[rname], "remove", SERVICES + "/vpls[name='bd200']")
        tgen.net[rname].cmd_raises(
            "ip link del vxlan200\nip link del br200"
            + ("\nip link del dummy200" if rname == "r2" else "")
        )

    for afi, prefix, gateway, _ in ROUTES:
        test_func = partial(_check_gateway_route, r3, afi, prefix, gateway, L3VNI_SVI)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r3: {}".format(result)


def test_gateway_ip_l2vni_svi_remote_host():
    """
    Without symmetric IRB host routes the remote gateway resolves over the
    L2VNI SVI, as before: stop r2 from advertising h2 with the L3VNI and
    check that r3 then installs the type-5 routes through h2 on the L2VNI
    SVI.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    # classic: vni 2234 prefix-routes-only in vrf-blue; with the model the
    # tenant's MAC/IP routes are asymmetric-only
    _tenant_commit(
        tgen.gears["r2"],
        {
            "domain": [
                {"name": "dc", "evpn": {"rt2-irb-model": {"send": "asymmetric-only"}}}
            ]
        },
    )

    # Have r2 learn h2 again, so that its type-2 routes no longer carry the
    # L3VNI.
    for _, _, gateway, _ in ROUTES:
        tgen.net["r2"].cmd_raises("ip neigh del {} dev {}".format(gateway, L2VNI_SVI))

    def _relearned():
        _learn_host(tgen)
        for _, _, gateway, _ in ROUTES:
            result = _check_host_macip(r3, gateway, local=False)
            if result is not None:
                return result
        return None

    _, result = topotest.run_and_expect(_relearned, None, count=30, wait=1)
    assert result is None, "r3 did not learn h2 again: {}".format(result)

    for afi, prefix, gateway, _ in ROUTES:
        host_prefix = "{}/{}".format(gateway, 32 if afi == "ip" else 128)
        test_func = partial(_no_host_route, r3, afi, host_prefix)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r3 still has a host route to {}: {}".format(
            gateway, result
        )

        test_func = partial(_check_gateway_route, r3, afi, prefix, gateway, L2VNI_SVI)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r3: {}".format(result)

        # h2 is a neighbor on r3's L2VNI SVI: the bridge and the L2VNI
        # deliver to it, the route has no encapsulation of its own.
        nexthop = "{} via interface {}".format(gateway, _ifindex(r3, L2VNI_SVI))
        test_func = partial(_check_fpm_route, r3, prefix, nexthop)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r3: {}".format(result)


def test_advertise_subnet():
    """
    advertise-subnet on r1's L2VNI: the subnet of its SVI (10.20.0.0/24) is
    advertised as a type-5 route of vrf-blue, imported by r2 and r3, and
    withdrawn when the command is removed.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    prefix = "10.20.0.0/24"

    def _check_type5_absent(router):
        return topotest.router_json_cmp(
            router,
            "show bgp vrf {} ipv4 unicast {} json".format(VRF, prefix),
            {"paths": None},
        )

    for rname in ("r2", "r3"):
        result = _check_type5_absent(tgen.gears[rname])
        assert result is None, "{}: {} already advertised".format(rname, prefix)

    _advertise_subnet(r1, True)
    for rname in ("r2", "r3"):
        test_func = partial(
            _check_type5_received, tgen.gears[rname], prefix, "10.100.0.1"
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "{}: {} not received from r1".format(rname, prefix)

    _advertise_subnet(r1, False)
    for rname in ("r2", "r3"):
        test_func = partial(_check_type5_absent, tgen.gears[rname])
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "{}: {} not withdrawn".format(rname, prefix)


def test_advertise_subnet_zebra_restart():
    """
    advertise-subnet across a zebra restart on r1. r1 has a second subnet
    on br100, removed while zebra is down. The new zebra takes the bridge
    domain's advertise-subnet-prefix-route from mgmtd, and bgpd drops only
    what the new zebra did not advertise once its replay is complete: the
    removed subnet goes, the surviving one stays advertised without a
    withdrawal in between: r1's bgpd never drops it (its log, "debug bgp
    zebra", names the swept prefixes) and its path on r2 and r3 keeps its
    last update time, which FRR derives to within a second. Removing the
    setting afterwards withdraws it, which a zebra that missed the setting
    takes for a no-op.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    prefix = "10.20.0.0/24"
    removed = "10.21.0.0/24"

    def check(pfx, present):
        for rname in ("r2", "r3"):
            router = tgen.gears[rname]
            if present:
                result = _check_type5_received(router, pfx, "10.100.0.1")
            else:
                result = topotest.router_json_cmp(
                    router,
                    "show bgp vrf {} ipv4 unicast {} json".format(VRF, pfx),
                    {"paths": None},
                )
            if result:
                return "{} {}: {}".format(rname, pfx, result)
        return None

    def last_update(rname):
        output = tgen.gears[rname].vtysh_cmd(
            "show bgp vrf {} ipv4 unicast {} json".format(VRF, prefix), isjson=True
        )
        return sorted(
            p["lastUpdate"]["epoch"]
            for p in output.get("paths", [])
            if p.get("nexthops", [{}])[0].get("ip") == "10.100.0.1"
        )

    r1.cmd_raises("ip addr add 10.21.0.1/24 dev br100")
    _advertise_subnet(r1, True)
    for pfx in (prefix, removed):
        _, result = topotest.run_and_expect(
            partial(check, pfx, True), None, count=30, wait=1
        )
        assert result is None, "before the restart: {}".format(result)
    before = {rname: last_update(rname) for rname in ("r2", "r3")}
    assert all(before.values()), before

    r1.vtysh_cmd("debug bgp zebra")
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    r1.cmd_raises("ip addr del 10.21.0.1/24 dev br100")
    start_router_daemons(tgen, "r1", ["zebra"])
    config_loads_ok(r1)
    _, result = topotest.run_and_expect(
        partial(check, removed, False), None, count=60, wait=1
    )
    assert result is None, "removed subnet after the restart: {}".format(result)
    result = check(prefix, True)
    assert result is None, "surviving subnet after the restart: {}".format(result)
    after = {rname: last_update(rname) for rname in ("r2", "r3")}
    for rname in before:
        assert len(after[rname]) == len(before[rname]) and all(
            abs(a - b) <= 1 for a, b in zip(after[rname], before[rname])
        ), "surviving subnet withdrawn in between: {} -> {}".format(before, after)
    swept = r1.run(
        "grep 'gone with the old zebra' {}/bgpd.log || true".format(r1.gearlogdir)
    )
    assert "prefix {} gone".format(removed) in swept, swept
    assert "prefix {} gone".format(prefix) not in swept, swept

    _advertise_subnet(r1, False)
    _, result = topotest.run_and_expect(
        partial(check, prefix, False), None, count=30, wait=1
    )
    assert result is None, "not withdrawn: {}".format(result)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
