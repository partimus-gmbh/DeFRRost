#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A tenant's entry in an EVPN domain without an L3VNI: it takes the routes of
its written import route targets and sends to each VTEP with that VTEP's own
VNI. It originates nothing. An L3VNI is taken from an entry and written
again, the settings beside it stay.

    r1-eth0 --+
    r2-eth0 --+-- s1 (10.0.0.0/24)
    r3-eth0 --+

Every VTEP has one single VXLAN device, vxlan48 with 10.10.10.<n>.

- r1 and r2 are the remote VTEPs: the VRF tenant with the L3VNI 3001 and
  3002, IP prefix routes of 203.0.11<n>.0/24 and 2001:db8:11<n>::/64, and a
  bridge domain with the host 10.1.<n>.10 and 2001:db8:a<n>::10.
- r3 has the VRFs
  - meta: no entry in the domain at the start. The tests write one,
  - green: the L3VNI 3003, imports r2's routes, announces 192.168.33.1/32,
  - shop: the L3VNI 3001, imports nothing. It makes r1's VNI one that r3
    declares, r2's is none of r3's, and gives r1's address no neighbor,
  - gleak and mleak: no L3VNI, the routes of green and of meta leaked with
    their EVPN forwarding.
"""

import json
import os
import re
import signal
import subprocess
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    kill_router_daemons,
    start_router_daemons,
    stop_router_daemons,
)
from lib.mgmt_edit import SERVICES, SERVICES_TOP, VRF_LIST, edits_ok, vrf_entry
from lib.mgmt_edit import vrf_xpath
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PINGS = 3
ZEBRA_PID = "/var/run/frr/zebra.pid"
L3VPN = "frr-services:l3vpn"
# what the remote VTEP n announces: IP prefix routes, MAC/IP routes
PREFIXES = {n: ("203.0.11%d.0/24" % n, "2001:db8:11%d::/64" % n) for n in (1, 2)}
HOSTS = {n: ("10.1.%d.10/32" % n, "2001:db8:a%d::10/128" % n) for n in (1, 2)}
ADDRESSES = {n: ("203.0.11%d.1" % n, "2001:db8:11%d::1" % n) for n in (1, 2)}
OWN = {"meta": "192.168.30.1/32", "green": "192.168.33.1/32"}


def rts(*numbers):
    return {"as2": [{"global-admin": 65000, "local-admin": n} for n in numbers]}


IMPORT_BOTH = {"route-target": {"import": rts(3001, 3002)}}
GREEN = {
    "l3vni": 3003,
    "rd": {"ipv4": {"administrator": "10.0.0.3", "assigned-number": 77}},
    "route-target": {"import": rts(3002), "export": rts(3003)},
    "ip-prefix-routes": {
        "ipv4": {"advertise": "enable"},
        "ipv6": {"advertise": "enable"},
    },
    "advertise-primary-ip": {"address": "10.10.10.3"},
    "rt2-irb-model": {"send": "asymmetric-only", "receive": "strip-symmetric"},
}


def _run(router, commands):
    for command in commands:
        router.cmd_raises(command)


def _vrf_commands(name, table):
    return [
        "ip link add %s type vrf table %d" % (name, table),
        "ip link set dev %s up" % name,
    ]


def _svd_commands(local, vlans):
    "br48 with vxlan48, vlans maps a VLAN to (VNI, the VRF of its SVI)."
    commands = [
        # its own MAC: without one it takes the lowest of its ports, and a change of
        # that takes the neighbors off its VLAN devices
        "ip link add br48 address 02:00:00:00:48:%02x type bridge stp_state 0"
        " vlan_filtering 1" % int(local.rsplit(".", 1)[1]),
        "ip link add vxlan48 type vxlan dstport 4789 local %s nolearning external ttl 64"
        % local,
        "ip link set dev vxlan48 master br48",
        "bridge link set dev vxlan48 vlan_tunnel on",
        "bridge link set dev vxlan48 neigh_suppress on",
        "bridge link set dev vxlan48 learning off",
    ]
    for vid, (vni, _) in vlans.items():
        commands += [
            "bridge vlan add vid %d dev br48 self" % vid,
            "bridge vlan add dev vxlan48 vid %d" % vid,
            "bridge vlan add dev vxlan48 vid %d tunnel_info id %d" % (vid, vni),
        ]
    commands += ["ip link set dev br48 up", "ip link set dev vxlan48 up"]
    for vid, (_, vrf) in vlans.items():
        commands += [
            "ip link add link br48 name vlan%d type vlan id %d" % (vid, vid),
            "ip link set dev vlan%d master %s" % (vid, vrf),
            "ip link set dev vlan%d up" % vid,
        ]
    return commands


def _dummy_commands(name, vrf, *addresses):
    commands = [
        "ip link add %s type dummy" % name,
        "ip link set dev %s master %s" % (name, vrf),
    ]
    for address in addresses:
        nodad = " nodad" if ":" in address else ""
        commands.append("ip address add %s dev %s%s" % (address, name, nodad))
    return commands + ["ip link set dev %s up" % name]


def _host_commands(n):
    "The host of r<n>'s bridge domain, on a port of VLAN 10."
    mac = "02:00:00:00:0%d:10" % n
    return [
        "ip link add port1 type dummy",
        "ip link set dev port1 master br48",
        "bridge vlan add dev port1 vid 10 pvid untagged",
        "ip link set dev port1 up",
        "ip address add 10.1.%d.1/24 dev vlan10" % n,
        "ip address add 2001:db8:a%d::1/64 dev vlan10 nodad" % n,
        "bridge fdb add %s dev port1 master static vlan 10" % mac,
        "ip neigh add 10.1.%d.10 lladdr %s dev vlan10 nud reachable" % (n, mac),
        "ip neigh add 2001:db8:a%d::10 lladdr %s dev vlan10 nud reachable" % (n, mac),
    ]


def _counter_commands(n):
    "Counters of the pings that left the tunnel towards ADDRESSES, by family."
    chain = "nft add rule inet m pre iifname vlan300 "
    counter = ' counter comment \\"%s\\"'
    return [
        "nft add table inet m",
        "nft 'add chain inet m pre { type filter hook prerouting priority -300 ; }'",
        chain
        + "ip daddr %s icmp type echo-request" % ADDRESSES[n][0]
        + counter % "ipv4",
        chain
        + "ip6 daddr %s icmpv6 type echo-request" % ADDRESSES[n][1]
        + counter % "ipv6",
    ]


def _underlay_commands(n, peers):
    commands = [
        "sysctl -w net.ipv4.conf.all.rp_filter=0",
        "sysctl -w net.ipv4.conf.default.rp_filter=0",
        "ip address add 10.10.10.%d/32 dev lo" % n,
    ]
    return commands + [
        "ip route add 10.10.10.%d/32 via 10.0.0.%d dev r%d-eth0 onlink" % (p, p, n)
        for p in peers
    ]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = Topogen({"s1": ("r1", "r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    for n in (1, 2):
        router = tgen.gears["r%d" % n]
        _run(router, _vrf_commands("tenant", 1001))
        _run(
            router,
            _svd_commands(
                "10.10.10.%d" % n,
                {300: (3000 + n, "tenant"), 10: (100 + n, "tenant")},
            ),
        )
        _run(
            router,
            _dummy_commands(
                "lo1", "tenant", ADDRESSES[n][0] + "/24", ADDRESSES[n][1] + "/64"
            ),
        )
        _run(router, _host_commands(n) + _counter_commands(n))
        # nobody sends to the host for longer than the kernel keeps such an entry
        topotest.neigh_gc_stale_time(router, devs=["vlan10"])
    r3 = tgen.gears["r3"]
    for table, vrf in enumerate(("meta", "green", "shop", "gleak", "mleak"), 1001):
        _run(r3, _vrf_commands(vrf, table))
    _run(r3, _svd_commands("10.10.10.3", {303: (3003, "green"), 301: (3001, "shop")}))
    for number, vrf in ((30, "meta"), (33, "green"), (35, "gleak"), (36, "mleak")):
        _run(
            r3,
            _dummy_commands(
                "d" + vrf,
                vrf,
                "192.168.%d.1/32" % number,
                "2001:db8:%d::1/128" % number,
            ),
        )
    for router in tgen.routers().values():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % router.name))
    for n, peers in ((1, [3]), (2, [3]), (3, [1, 2])):
        _run(tgen.gears["r%d" % n], _underlay_commands(n, peers))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def fixture_skip(tgen):
    """Only a daemon that is gone stops the next case. A failed one leaves an
    error in tgen, but each case makes the state it needs."""
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)


@pytest.fixture(name="r3")
def fixture_r3(tgen):
    "r3, its configuration is that of the start again after the test."
    router = tgen.gears["r3"]
    _expect(lambda: _paths(router, "green", PREFIXES[2][0]), 1, "green has r2's route")
    green = vrf_entry(router, "green")[L3VPN]["domain"][0]["evpn"]
    yield router
    edits_ok(
        router,
        [("remove", vrf_xpath("meta", "/" + L3VPN), None)] + _entry("green", green),
    )


# Configuration


def _entry(vrf, evpn):
    "The edits that make evpn the whole of vrf's entry in the domain."
    entry = {
        "name": vrf,
        "type": "tenant",
        L3VPN: {"domain": [{"name": "dc", "evpn": evpn}]},
    }
    return [
        ("remove", vrf_xpath(vrf, "/" + L3VPN), None),
        ("merge", vrf_xpath(vrf), {VRF_LIST: [entry]}),
    ]


def _written(router, vrf):
    "The evpn of vrf's entry in the running configuration."
    entry = vrf_entry(router, vrf).get(L3VPN, {}).get("domain", [{}])[0]
    return entry.get("evpn", {})


# State


def _expect(get, want, what, count=40):
    _, result = topotest.run_and_expect(get, want, count=count, wait=1)
    assert result == want, "%s: %s, expected %s" % (what, result, want)


def _never(get, want, what, count=15):
    "get() does not become want within count seconds."
    _, result = topotest.run_and_expect(get, want, count=count, wait=1)
    assert result != want, "%s: %s" % (what, result)


def _paths(router, vrf, prefix):
    "The number of valid paths of prefix in bgpd's table of vrf."
    family = "ipv6" if ":" in prefix else "ipv4"
    output = router.vtysh_cmd(
        "show bgp vrf %s %s unicast %s json" % (vrf, family, prefix), isjson=True
    )
    return len([path for path in (output or {}).get("paths", []) if path.get("valid")])


def _type5(router, prefix):
    "router's EVPN table has an IP prefix route of prefix."
    address, length = prefix.split("/")
    route = "[5]:[0]:[%s]:[%s]" % (length, address)
    output = router.vtysh_cmd("show bgp l2vpn evpn route type prefix json", isjson=True)
    return any(isinstance(rd, dict) and route in rd for rd in (output or {}).values())


def _zebra_route(router, vrf, prefix):
    "zebra's BGP route: per nexthop its device, active and the source's status."
    family = "ipv6" if ":" in prefix else "ip"
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, vrf, prefix), isjson=True
    )
    for route in (output or {}).get(prefix, []):
        if route.get("protocol") == "bgp":
            logger.info("%s: %s in %s: %s", router.name, prefix, vrf, route)
            return [
                (
                    nh.get("interfaceName"),
                    nh.get("active", False),
                    nh.get("tunnelSource"),
                )
                for nh in route.get("nexthops", [])
            ]
    return None


def _sent_or_why(router, vrf, prefix):
    "zebra's BGP route: per nexthop whether it is active, else why not."
    family = "ipv6" if ":" in prefix else "ip"
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, vrf, prefix), isjson=True
    )
    for route in (output or {}).get(prefix, []):
        if route.get("protocol") == "bgp":
            return [
                (nh.get("active", False), nh.get("evpnInactiveReason"))
                for nh in route.get("nexthops", [])
            ]
    return None


SENT = [("vxlan48", True, "10.10.10.3")]
META = vrf_xpath("meta", "/" + L3VPN + "/domain[name='dc']")
VTEP = SERVICES + "/domain[name='dc']/transport/vxlan/endpoint[name='vtep']"


def _expect_sent(router, vrf, n):
    "r<n>'s prefixes leave vxlan48 from its address."
    for prefix in PREFIXES[n]:
        _expect(
            lambda p=prefix: _zebra_route(router, vrf, p),
            SENT,
            "%s: route %s in %s" % (router.name, prefix, vrf),
        )


def _expect_why(router, vrf, why):
    "r1's prefixes in vrf are inactive, with the reason why."
    for prefix in PREFIXES[1]:
        _expect(
            lambda p=prefix: _sent_or_why(router, vrf, p),
            [(False, why)],
            "%s: route %s in %s" % (router.name, prefix, vrf),
        )


def _neighbor(router, n, device="vxlan48"):
    "The MACs of r<n>'s VTEP address on the device."
    output = router.cmd_raises("ip -j neigh show 10.10.10.%d dev %s" % (n, device))
    return [entry.get("lladdr") for entry in json.loads(output or "[]")]


def _router_mac(router):
    return json.loads(router.cmd_raises("ip -j link show vlan300"))[0]["address"]


def _counters(router):
    counters = {}
    for item in json.loads(router.cmd_raises("nft -j list table inet m"))["nftables"]:
        rule = item.get("rule", {})
        for expr in rule.get("expr", []):
            if "counter" in expr:
                counters[rule["comment"]] = expr["counter"]["packets"]
    return counters


def _arrived(tgen, vrf, n):
    "The pings from r3's vrf that r<n> took out of its tunnel, by family."
    receiver = tgen.gears["r%d" % n]
    before = _counters(receiver)
    for address in ADDRESSES[n]:
        tgen.gears["r3"].cmd(
            "ip vrf exec %s ping %s -c %d -i 0.2 -W 1 %s"
            % (vrf, "-6" if ":" in address else "-4", PINGS, address)
        )
    after = _counters(receiver)
    return {family: after[family] - before[family] for family in after}


def _expect_arrives(tgen, vrf, n):
    _expect(
        lambda: _arrived(tgen, vrf, n),
        {"ipv4": PINGS, "ipv6": PINGS},
        "pings from r3's %s that leave the tunnel at r%d" % (vrf, n),
        count=15,
    )


def _l3vni(router, vni):
    output = router.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
    return (output or {}).get("state")


# What the tenants with an L3VNI do


def test_converged(tgen, r3):
    "green sends to r2, its prefix is at both peers, meta and shop have nothing."
    _expect_sent(r3, "green", 2)
    _expect_arrives(tgen, "green", 2)
    for name in ("r1", "r2"):
        _expect(
            lambda n=name: _type5(tgen.gears[n], OWN["green"]), True, name + ": green"
        )
    for host in HOSTS[2]:
        _expect(lambda h=host: _paths(r3, "green", h), 1, "r2's host " + host)
    for vrf in ("meta", "shop"):
        for prefix in PREFIXES[1] + PREFIXES[2]:
            assert _paths(r3, vrf, prefix) == 0, "%s in %s" % (prefix, vrf)


def test_leaked_into_a_vrf_without_l3vni(tgen, r3):
    """gleak has no L3VNI and sends green's routes with r2's VNI. The VXLAN
    device needs no bridge entry with that VNI for it."""
    _expect_sent(r3, "gleak", 2)
    _expect_arrives(tgen, "gleak", 2)
    fdb = json.loads(r3.cmd_raises("bridge -j fdb show dev vxlan48"))
    assert not [entry for entry in fdb if entry.get("vni") == 3002], fdb


# An entry without an L3VNI


def test_entry_without_settings(tgen, r3):
    "It is taken and shown: no route comes in, none goes out."
    edits_ok(r3, _entry("meta", {}))
    _never(lambda: _paths(r3, "meta", PREFIXES[1][0]), 1, "meta has r1's route")
    assert not _type5(r3, OWN["meta"]), "meta's prefix is an EVPN route"
    domain = r3.vtysh_cmd("show evpn domain json", isjson=True)
    kinds = {i.get("entry"): i.get("kind") for i in domain["instances"]}
    assert kinds.get("meta") == "consumer", domain


SETTINGS = {
    "import": {"route-target": {"import": rts(7000)}},
    "export": {"route-target": {"export": rts(7000)}},
    "rd": {"rd": {"ipv4": {"administrator": "10.0.0.3", "assigned-number": 78}}},
    "prefix-routes": {"ip-prefix-routes": GREEN["ip-prefix-routes"]},
    "primary-ip": {"advertise-primary-ip": {"address": "10.10.10.3"}},
    "irb-send": {"rt2-irb-model": {"send": "asymmetric-only"}},
    "irb-receive": {"rt2-irb-model": {"receive": "strip-symmetric"}},
}


@pytest.mark.parametrize("name", SETTINGS)
def test_setting_without_l3vni(r3, name):
    "The entry takes the setting without an L3VNI, meta announces nothing with it."
    edits_ok(r3, _entry("meta", SETTINGS[name]))
    assert _written(r3, "meta") == SETTINGS[name]
    _never(lambda: _type5(r3, OWN["meta"]), True, "meta's prefix is an EVPN route")


@pytest.mark.parametrize("leaf", ["send", "receive"])
def test_tenant_irb_model_without_l3vni(r3, leaf):
    "The tenant's own rt2-irb-model beside an entry without an L3VNI."
    model = {"rt2-irb-model": {leaf: GREEN["rt2-irb-model"][leaf]}}
    entry = {
        "name": "meta",
        "type": "tenant",
        L3VPN: {"evpn": model, "domain": [{"name": "dc"}]},
    }
    edits_ok(r3, [("merge", vrf_xpath("meta"), {VRF_LIST: [entry]})])
    assert vrf_entry(r3, "meta")[L3VPN]["evpn"] == model


def test_subnet_route_without_l3vni(r3):
    "advertise-subnet-prefix-route of a bridge domain of meta."
    evpn = {"vni": 103, "advertise-subnet-prefix-route": "enable"}
    vpls = {"name": "bd3", "vrf": "meta", "domain": [{"name": "dc", "evpn": evpn}]}
    edits_ok(
        r3, _entry("meta", {}) + [("merge", SERVICES, {SERVICES_TOP: {"vpls": [vpls]}})]
    )
    edits_ok(r3, [("remove", SERVICES + "/vpls[name='bd3']", None)])


def test_consumer_takes_routes(r3):
    "meta has the prefixes and the hosts of both peers, of two VNIs."
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    for n in (1, 2):
        for prefix in PREFIXES[n] + HOSTS[n]:
            _expect(lambda p=prefix: _paths(r3, "meta", p), 1, "%s in meta" % prefix)
    assert not _type5(r3, OWN["meta"]), "meta's prefix is an EVPN route"


@pytest.mark.parametrize(
    "receive,hosts", [("accept-symmetric", 1), ("strip-symmetric", 0)]
)
def test_consumer_irb_receive(r3, receive, hosts):
    "rt2-irb-model receive decides about r1's hosts in meta, not about its prefixes."
    edits_ok(r3, _entry("meta", {**IMPORT_BOTH, "rt2-irb-model": {"receive": receive}}))
    for prefix in PREFIXES[1]:
        _expect(lambda p=prefix: _paths(r3, "meta", p), 1, "%s in meta" % prefix)
    for host in HOSTS[1]:
        _expect(lambda h=host: _paths(r3, "meta", h), hosts, "%s in meta" % host)


def test_consumer_route_leaves_the_vxlan_device(r3):
    "The prefixes of both peers in meta leave vxlan48, whether r3 has their VNI or not."
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    for n in (1, 2):
        _expect_sent(r3, "meta", n)


def test_consumer_two_vxlan_devices(r3):
    """With a second single VXLAN device meta's routes are inactive and say
    why. An endpoint names the device, or the second one goes: they are sent."""
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    try:
        r3.cmd_raises(
            "ip link add vxlan49 type vxlan dstport 4790 local 10.10.10.3 external"
        )
        r3.cmd_raises("ip link set dev vxlan49 up")
        _expect_why(r3, "meta", "ambiguous")
        endpoint = {"name": "vtep", "source-address": "10.10.10.3"}
        domain = {"name": "dc", "transport": {"vxlan": {"endpoint": [endpoint]}}}
        named = {"frr-services:domain": [{"name": "dc", "endpoint": "vtep"}]}
        edits_ok(
            r3,
            [
                ("merge", SERVICES, {SERVICES_TOP: {"domain": [domain]}}),
                ("merge", META, named),
            ],
        )
        _expect_sent(r3, "meta", 1)
        edits_ok(r3, [("remove", META + "/endpoint", None), ("remove", VTEP, None)])
        _expect_why(r3, "meta", "ambiguous")
    finally:
        r3.cmd("ip link del dev vxlan49")
        edits_ok(r3, [("remove", META + "/endpoint", None), ("remove", VTEP, None)])
    _expect_sent(r3, "meta", 1)


def test_consumer_neighbor(tgen, r3, short_keep):
    """Only meta uses r1: r1's VTEP address has r1's router MAC, and loses it a while
    after meta's last route."""
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    _expect(
        lambda: _neighbor(r3, 1),
        [_router_mac(tgen.gears["r1"])],
        "r3's neighbor of r1's VTEP address",
    )
    edits_ok(r3, _entry("meta", {}))
    _expect(lambda: _neighbor(r3, 1), [], "the neighbor after meta's last route")


# What makes the kernel drop the neighbors of vxlan48, which is behind it as before
LOSSES = {
    "flap": 3 * ("link set dev vxlan48 down", "link set dev vxlan48 up"),
    "mac": (
        "link set dev vxlan48 address 02:00:00:00:00:99",
        "link set dev vxlan48 address %s",
    ),
    "neighbors": (
        "neigh del 10.10.10.1 dev vxlan48",
        "neigh del 10.10.10.2 dev vxlan48",
    ),
}


@pytest.mark.parametrize("loss", LOSSES)
def test_neighbors_the_kernel_dropped(tgen, r3, loss):
    """vxlan48 loses its neighbors and is again what it was, all before zebra reads
    the first message of it. meta has its neighbor of r1 back, green its of r2."""
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    _expect_sent(r3, "green", 2)
    macs = {n: [_router_mac(tgen.gears["r%d" % n])] for n in (1, 2)}
    for n in (1, 2):
        _expect(lambda n=n: _neighbor(r3, n), macs[n], "r3's neighbor of r%d" % n)
    own = json.loads(r3.cmd_raises("ip -j link show dev vxlan48"))[0]["address"]

    assert r3.signal_locked_pidfile(ZEBRA_PID, signal.SIGSTOP)
    try:
        _run(r3, ["ip " + line.replace("%s", own) for line in LOSSES[loss]])
        dropped = {n: _neighbor(r3, n) for n in (1, 2)}
    finally:
        assert r3.signal_locked_pidfile(ZEBRA_PID, signal.SIGCONT)
    assert dropped == {1: [], 2: []}, "the kernel kept the neighbors"

    for n, vrf in ((1, "meta"), (2, "green")):
        _expect(lambda n=n: _neighbor(r3, n), macs[n], "r3's neighbor of r%d again" % n)
        _expect_sent(r3, vrf, n)
        _expect_arrives(tgen, vrf, n)


def test_consumer_packets_arrive(tgen, r3):
    "Packets of meta leave the tunnel at r1 and at r2."
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    for n in (1, 2):
        _expect_sent(r3, "meta", n)
        _expect_arrives(tgen, "meta", n)


# Two single VXLAN devices, an endpoint for each. Which one is meta's is a commit.


NHG = "/frr-router:router/nexthop-group"
# the keep-time where none is configured
KEEP = 180
# the neighbor stays for the keep-time and this many seconds behind its last user
BEHIND = 10


def _nhg_settings(router, **settings):
    named = {name.replace("_", "-"): value for name, value in settings.items()}
    edits_ok(router, [("merge", NHG, {"frr-router:nexthop-group": named})])


def _nhg_defaults(router, *names):
    edits_ok(router, [("remove", "%s/%s" % (NHG, name), None) for name in names])


def _is_up(router, device):
    output = router.vtysh_cmd("show interface %s json" % device, isjson=True)
    return output[device]["administrativeStatus"] == "up"


@pytest.fixture(name="short_keep")
def fixture_short_keep(r3):
    """Next hop groups that nobody uses stay for 3 s. A user of a neighbor that left before
    that has the time it left with, and that ends with the device."""
    _nhg_settings(r3, keep_time=3)
    r3.cmd_raises("ip link set dev vxlan48 down")
    _expect(lambda: _is_up(r3, "vxlan48"), False, "zebra has vxlan48 down")
    r3.cmd_raises("ip link set dev vxlan48 up")
    _expect(lambda: _is_up(r3, "vxlan48"), True, "zebra has vxlan48 up")
    _expect_sent(r3, "green", 2)
    yield 3
    _nhg_defaults(r3, "keep-time")


def _meta_on(router, endpoint):
    named = {"frr-services:domain": [{"name": "dc", "endpoint": endpoint}]}
    edits_ok(router, [("merge", META, named)])


@pytest.fixture(name="two_devices")
def fixture_two_devices(tgen, r3):
    "meta goes to r1 over vxlan48, vxlan49 is there."
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    r3.cmd_raises(
        "ip link add vxlan49 type vxlan dstport 4790 local 10.10.10.3 external"
    )
    r3.cmd_raises("ip link set dev vxlan49 up")
    endpoints = [
        {"name": name, "source-address": "10.10.10.3", "udp-port": port}
        for name, port in (("vtep", 4789), ("other", 4790))
    ]
    domain = {"name": "dc", "transport": {"vxlan": {"endpoint": endpoints}}}
    try:
        edits_ok(r3, [("merge", SERVICES, {SERVICES_TOP: {"domain": [domain]}})])
        _meta_on(r3, "vtep")
        _expect_sent(r3, "meta", 1)
        _expect_arrives(tgen, "meta", 1)
        yield
    finally:
        edits_ok(
            r3,
            [
                ("remove", META + "/endpoint", None),
                ("remove", VTEP, None),
                ("remove", VTEP.replace("'vtep'", "'other'"), None),
            ],
        )
        r3.cmd("ip link del dev vxlan49")


def _kernel_device(router, vrf, prefix):
    "The devices of the kernel's route."
    routes = router.cmd_raises("ip -j route show vrf %s %s" % (vrf, prefix))
    return [route.get("dev") for route in json.loads(routes or "[]")]


def _moved(r3):
    "zebra has decided for vxlan49."
    _expect(
        lambda: _zebra_route(r3, "meta", PREFIXES[1][0]),
        [("vxlan49", True, "10.10.10.3")],
        "zebra's route of r1's prefix in meta",
    )


def test_consumer_moves_to_another_device(tgen, r3, short_keep, two_devices):
    """The route goes over vxlan49 then, r1's address has its neighbor there, and in a
    while there alone."""
    mac = _router_mac(tgen.gears["r1"])
    _expect(lambda: _neighbor(r3, 1), [mac], "r3's neighbor of r1")
    _meta_on(r3, "other")
    _moved(r3)
    prefix = PREFIXES[1][0]
    _expect(
        lambda: _kernel_device(r3, "meta", prefix), ["vxlan49"], "the kernel's route"
    )
    _expect(lambda: _neighbor(r3, 1, "vxlan49"), [mac], "r3's neighbor of r1")
    _expect(lambda: _neighbor(r3, 1), [], "the neighbor on vxlan48")


# The kernel takes no next hop to r1's address: it is a broadcast address for it. The
# tunnels to it find their way before they come to that.
REFUSES = (
    "ip rule add pref 200 lookup local",
    "ip rule del pref 0 lookup local",
    "ip rule add pref 100 to 10.10.10.1 lookup main",
    "ip route add broadcast 10.10.10.1 dev r3-eth0 table local",
)
TAKES = (
    "ip route del broadcast 10.10.10.1 dev r3-eth0 table local",
    "ip rule add pref 0 lookup local",
    "ip rule del pref 100",
    "ip rule del pref 200",
)


def test_consumer_moves_and_the_kernel_refuses(tgen, r3, two_devices):
    """The kernel keeps the route over vxlan48 when it refuses the one over vxlan49, and
    its neighbor there too: the packets still arrive at r1. IPv4 only: for IPv6 the old
    route is deleted first."""
    mac = _router_mac(tgen.gears["r1"])
    prefix = PREFIXES[1][0]
    _expect(lambda: _neighbor(r3, 1), [mac], "r3's neighbor of r1")
    _run(r3, REFUSES)
    try:
        _expect(
            lambda: _arrived(tgen, "meta", 1)["ipv4"], PINGS, "pings before", count=5
        )
        _meta_on(r3, "other")
        _moved(r3)
        _never(
            lambda: _neighbor(r3, 1), [], "the neighbor on vxlan48 is gone", count=10
        )
        assert _kernel_device(r3, "meta", prefix) == ["vxlan48"], "no refusal"
        assert _arrived(tgen, "meta", 1)["ipv4"] == PINGS, "pings behind the refusal"
    finally:
        _run(r3, TAKES)
    _meta_on(r3, "vtep")
    _expect_sent(r3, "meta", 1)
    _expect_arrives(tgen, "meta", 1)


# How long the neighbor of an endpoint stays. The kernel can have a route by it that zebra
# has let go: that ends with its next hop object, if zebra made one for it.

OBJECTS = {
    "objects": ({}, True),
    "objects of daemons alone": ({"protocol_only": True}, False),
    "no objects": ({"kernel_install": False}, False),
}


def _groups_to_r1(router):
    "The numbers of zebra's next hop groups that go to r1's VTEP address."
    output = router.vtysh_cmd("show nexthop-group rib json", isjson=True)
    return [
        number
        for groups in (output or {}).values()
        for number, group in groups.items()
        for nh in group.get("nexthops", [])
        if nh.get("ip", "").endswith("10.10.10.1")
    ]


@pytest.fixture(name="route_ends", params=OBJECTS.values(), ids=OBJECTS.keys())
def fixture_route_ends(r3, short_keep, request):
    "Whether a route that zebra lost ends with its next hop object."
    settings, ends = request.param
    before = _groups_to_r1(r3)
    if settings:
        _nhg_settings(r3, **settings)
    yield ends
    if settings:
        # a group from before a change of kernel-install stays in the form it has
        try:
            edits_ok(r3, [("remove", vrf_xpath("meta", "/" + L3VPN), None)])
            _expect(
                lambda: [n for n in _groups_to_r1(r3) if n not in before],
                [],
                "new groups to r1's VTEP address",
            )
        finally:
            _nhg_defaults(r3, *[name.replace("_", "-") for name in settings])


def _meta_leaves(router, n):
    "meta takes the routes of the other remote VTEP alone, n is none of its any more."
    edits_ok(router, _entry("meta", {"route-target": {"import": rts(3003 - n)}}))


def _follow_the_end(router, prefix, keep, route_ends, since):
    """The neighbor of r1 is there as long as the kernel's route is, and goes when its
    time is over, not earlier. A route that does not end is left without it: the limit.
    """
    route = None

    def look():
        nonlocal route
        # in this order: a route that goes in between is no fault
        route = _kernel_device(router, "meta", prefix)
        return _neighbor(router, 1)

    topotest.expect_within(look, [], keep + BEHIND + 15, "the neighbor goes")
    passed = time.monotonic() - since
    logger.info("the neighbor went after %.1f s, the route is %s", passed, route)
    assert passed >= keep + BEHIND - 1, "the neighbor went early"
    if route_ends:
        assert not route, "the neighbor went before the route"
    else:
        assert route, "the route ended by itself"


def test_neighbor_of_a_route_that_zebra_lost(tgen, r3, short_keep, route_ends):
    """The kernel does not let the last route go: it has another routing protocol's
    number by now, so zebra's delete finds nothing. Its packets arrive until it ends."""
    prefix = PREFIXES[1][0]
    show = "ip route show vrf meta " + prefix
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    _expect_arrives(tgen, "meta", 1)
    route = r3.cmd_raises(show).strip()
    number = re.search(r"nhid (\d+)", route)
    assert bool(number) == route_ends, route
    if number:
        metric = re.search(r"metric (\d+)", route).group(1)
        route = "%s nhid %s proto bgp metric %s" % (prefix, number.group(1), metric)
    r3.cmd_raises("ip route replace vrf meta " + route.replace("bgp", "ospf"))
    since = time.monotonic()
    try:
        _meta_leaves(r3, 1)
        _expect(lambda: _zebra_route(r3, "meta", prefix), None, "zebra's route")
        assert _kernel_device(r3, "meta", prefix) == ["vxlan48"], "it was deleted"
        assert _arrived(tgen, "meta", 1)["ipv4"] == PINGS, "pings by the route"
        _follow_the_end(r3, prefix, short_keep, route_ends, since)
    finally:
        r3.cmd("ip route del vrf meta %s proto ospf" % prefix)


def test_neighbor_behind_a_refused_move(tgen, r3, short_keep, route_ends, two_devices):
    "The kernel refuses the route over another device and keeps the old one."
    prefix = PREFIXES[1][0]
    _run(r3, REFUSES)
    try:
        since = time.monotonic()
        _meta_on(r3, "other")
        _moved(r3)
        assert _kernel_device(r3, "meta", prefix) == ["vxlan48"], "no refusal"
        assert _arrived(tgen, "meta", 1)["ipv4"] == PINGS, "pings behind the refusal"
        _follow_the_end(r3, prefix, short_keep, route_ends, since)
    finally:
        _run(r3, TAKES)
    _meta_on(r3, "vtep")
    _expect_sent(r3, "meta", 1)
    _expect_arrives(tgen, "meta", 1)


def _stays_for(router, device="vxlan48"):
    "The seconds that zebra still keeps r1's neighbor on the device, which nobody uses."
    output = router.vtysh_cmd("show evpn next-hops svd ip 10.10.10.1 json", isjson=True)
    return (output or {}).get(device, {}).get("unusedStaysForSeconds", 0)


def test_neighbor_that_nobody_uses_is_shown(r3, short_keep):
    "How long it stays is said as long as nobody uses it."
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    assert _stays_for(r3) == 0
    _meta_leaves(r3, 1)
    _expect(lambda: _zebra_route(r3, "meta", PREFIXES[1][0]), None, "zebra's route")
    assert 0 < _stays_for(r3) <= short_keep + BEHIND
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    assert _stays_for(r3) == 0


def test_neighbor_of_an_endpoint_that_comes_back(tgen, r3, short_keep):
    "Within the time: it is one neighbor all along, the kernel hears nothing of it."
    mac = _router_mac(tgen.gears["r1"])
    prefix = PREFIXES[1][0]
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    _expect(lambda: _neighbor(r3, 1), [mac], "r3's neighbor of r1")
    monitor = r3.popen("ip monitor neigh dev vxlan48", stdout=subprocess.PIPE)
    try:
        _meta_leaves(r3, 1)
        _expect(lambda: _zebra_route(r3, "meta", prefix), None, "zebra's route")
        edits_ok(r3, _entry("meta", IMPORT_BOTH))
        _expect_sent(r3, "meta", 1)
        _never(lambda: _neighbor(r3, 1), [], "the neighbor is gone", count=20)
    finally:
        monitor.terminate()
        heard = monitor.communicate()[0]
    heard = heard.decode() if isinstance(heard, bytes) else heard
    assert "10.10.10.1 " not in heard, heard
    _expect_arrives(tgen, "meta", 1)


def test_neighbor_of_a_device_that_goes(tgen, r3, short_keep, two_devices):
    "It goes with its device at once, and zebra keeps nothing of it."
    _meta_on(r3, "other")
    _moved(r3)
    _meta_on(r3, "vtep")
    _expect_sent(r3, "meta", 1)
    assert _stays_for(r3, "vxlan49") > 0
    r3.cmd_raises("ip link set dev vxlan49 down")
    topotest.expect_within(
        lambda: "vxlan49"
        in r3.vtysh_cmd("show evpn next-hops svd ip 10.10.10.1 json", isjson=True),
        False,
        5,
        "zebra has none on vxlan49",
    )
    assert _neighbor(r3, 1, "vxlan49") == []
    _expect_arrives(tgen, "meta", 1)


def test_neighbor_of_an_earlier_zebra(tgen, r3):
    """The endpoint left within the time before a crash of zebra. The next one takes its
    neighbor for one whose time begins with its own start."""
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    _meta_leaves(r3, 1)
    _expect(lambda: _zebra_route(r3, "meta", PREFIXES[1][0]), None, "zebra's route")
    assert _neighbor(r3, 1), "the neighbor went early"
    kill_router_daemons(tgen, "r3", ["zebra"])
    since = time.monotonic()
    start_router_daemons(tgen, "r3", ["zebra"])
    _expect(lambda: _neighbor(r3, 1), [], "the neighbor", count=KEEP + BEHIND + 30)
    assert time.monotonic() - since >= KEEP + BEHIND, "the neighbor went early"
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    _expect_arrives(tgen, "meta", 1)


@pytest.mark.parametrize("grace, keep", [(0, KEEP + 20), (40, 3)], ids=["start", "GR"])
def test_neighbor_of_an_earlier_zebra_alone(tgen, r3, grace, keep):
    """No bgpd is there to ask for anything. Zebra has the neighbor from one before it. In
    the time that a graceful restart gives the routes of that one forward by it, however
    long that is and whoever ends before: a zebra that was stopped and leaves its routes
    (-r), and one that crashed.
    The neighbor's own time begins when these routes are swept, without a graceful
    restart at the start. The host is up longer than any neighbor stays, so a time from
    its boot on would be over."""
    _expect(lambda: time.monotonic() > KEEP + BEHIND, True, "the host is up", 200)
    router = r3.net
    before = router.daemons_options.get("zebra", "")
    options = "-K%d -r" % grace if grace else ""
    _nhg_settings(r3, keep_time=keep)
    try:
        edits_ok(r3, _entry("meta", IMPORT_BOTH))
        _expect_sent(r3, "meta", 1)
        _expect_arrives(tgen, "meta", 1)
        kill_router_daemons(tgen, "r3", ["bgpd", "zebra"])
        router.daemons_options["zebra"] = " ".join((before, options)).strip()
        for end in (stop_router_daemons, kill_router_daemons) if grace else ():
            start_router_daemons(tgen, "r3", ["zebra"])
            end(tgen, "r3", ["zebra"])
        since = time.monotonic()
        start_router_daemons(tgen, "r3", ["zebra"])
        while time.monotonic() - since < grace - 5:
            assert _neighbor(r3, 1), "the neighbor went in the grace"
            assert _arrived(tgen, "meta", 1) == {"ipv4": PINGS, "ipv6": PINGS}
        stays = grace + keep + BEHIND
        topotest.expect_within(
            lambda: _neighbor(r3, 1),
            [],
            stays + 20 - (time.monotonic() - since),
            "the neighbor goes",
        )
        assert time.monotonic() - since >= stays, "the neighbor went early"
    finally:
        router.daemons_options["zebra"] = before
        start_router_daemons(tgen, "r3", ["bgpd"])
        _nhg_defaults(r3, "keep-time")
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    _expect_arrives(tgen, "meta", 1)


def test_neighbor_of_an_earlier_zebra_unconfigured(tgen, r3, short_keep):
    """Zebra starts gracefully and has no configuration yet, so its first read of the
    kernel is the only one. The neighbor has the time of the default behind the sweep. A
    configuration with a shorter one does not end it: the next hop objects that the sweep
    left have the time that was then."""
    _expect(lambda: time.monotonic() > KEEP + BEHIND, True, "the host is up", 200)
    router = r3.net
    before = router.daemons_options.get("zebra", "")
    away = ["bgpd", "mgmtd"]
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    kill_router_daemons(tgen, "r3", ["zebra"] + away)
    try:
        router.daemons_options["zebra"] = (before + " -K5").strip()
        start_router_daemons(tgen, "r3", ["zebra"])
        early = "the neighbor went early"
        _never(lambda: _neighbor(r3, 1), [], early, count=5 + short_keep + BEHIND + 5)
        start_router_daemons(tgen, "r3", [away.pop()])
        _never(lambda: _neighbor(r3, 1), [], early, count=10)
    finally:
        router.daemons_options["zebra"] = before
        start_router_daemons(tgen, "r3", away)
    _expect_sent(r3, "meta", 1)
    _expect_arrives(tgen, "meta", 1)


def test_consumer_leaked_on(r3):
    "meta's routes leaked into mleak leave the device they leave in meta."
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "mleak", 1)


# Prefix routes with a gateway IP, the host of that address is resolved in meta

# r1's routes by its own host, and by a host that r3 has itself
BEHIND_HOST = {"198.51.100.0/24": "10.1.1.10", "2001:db8:b1::/64": "2001:db8:a1::10"}
BEHIND_BD = {"198.51.101.0/24": "10.3.0.10"}
RESOLVE = SERVICES + "/domain[name='dc']/evpn/gateway-ip-resolution/mode"


@pytest.fixture(name="gateways")
def fixture_gateways(tgen):
    "r1 announces BEHIND_HOST and BEHIND_BD with their gateways."
    r1 = tgen.gears["r1"]
    rows = {**BEHIND_HOST, **BEHIND_BD}
    entry = "/" + L3VPN + "/domain[name='dc']/evpn/ip-prefix-routes/%s/gateway-ip"
    family = "/frr-bgp:bgp/address-family/%s-unicast/redistribute[protocol='kernel']"
    families = {}
    for name in ("ipv4", "ipv6"):
        families[name + "-unicast"] = {"redistribute": [{"protocol": "kernel"}]}
    routes = {name: {"gateway-ip": "enable"} for name in ("ipv4", "ipv6")}
    tenant = {
        "name": "tenant",
        "type": "tenant",
        L3VPN: {"domain": [{"name": "dc", "evpn": {"ip-prefix-routes": routes}}]},
        "frr-bgp:bgp": {"address-family": families},
    }
    edits_ok(r1, [("merge", vrf_xpath("tenant"), {VRF_LIST: [tenant]})])
    command = "ip route %s vrf tenant %s via %s dev vlan10 onlink"
    _run(r1, [command % ("add", *row) for row in rows.items()])
    yield r1
    _run(r1, [command % ("del", *row) for row in rows.items()])
    edits_ok(
        r1,
        [
            ("remove", vrf_xpath("tenant", path % name), None)
            for name in ("ipv4", "ipv6")
            for path in (entry, family)
        ],
    )


@pytest.fixture(name="resolving")
def fixture_resolving(r3):
    "meta imports from r1, r3 resolves gateway IPs by MAC/IP routes."
    edits_ok(r3, _entry("meta", IMPORT_BOTH) + _resolve("strict"))
    yield r3
    edits_ok(r3, _resolve(None))


def _resolve(mode):
    "The gateway-ip-resolution mode of r3's domain, None: unset."
    domain = {"name": "dc", "evpn": {"gateway-ip-resolution": {"mode": mode}}}
    if mode:
        return [("merge", SERVICES, {SERVICES_TOP: {"domain": [domain]}})]
    return [("remove", RESOLVE, None)]


def _leaves_by(router, vrf, prefix):
    "The devices that zebra sends prefix to in vrf."
    family = "ipv6" if ":" in prefix else "ip"
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, vrf, prefix), isjson=True
    )
    return {
        nexthop["interfaceName"]
        for route in (output or {}).get(prefix, [])
        for nexthop in route.get("nexthops", [])
        if nexthop.get("fib") and "interfaceName" in nexthop
    }


def _expect_gateway(router, prefix, device):
    "prefix of meta is valid and leaves by device, None: it is neither."
    _expect(
        lambda: _paths(router, "meta", prefix),
        int(device is not None),
        prefix + " valid",
    )
    _expect(
        lambda: _leaves_by(router, "meta", prefix),
        {device} if device else set(),
        prefix + " in zebra",
    )


def test_gateway_behind_a_host(gateways, resolving):
    """The gateway is r1's host, whose route meta imports: the prefixes are sent as
    that host is. Without the host's route they are not, though a prefix covers it."""
    for prefix in BEHIND_HOST:
        _expect_gateway(resolving, prefix, "vxlan48")
    _run(
        gateways,
        [
            "nft add table inet g",
            "nft 'add chain inet g pre { type filter hook prerouting priority -300 ; }'",
            "nft add rule inet g pre iifname vlan300 ip daddr 198.51.100.1 counter",
        ],
    )
    try:
        _expect(
            lambda: _behind_host(gateways, resolving), PINGS, "pings by the gateway"
        )
    finally:
        _run(gateways, ["nft delete table inet g"])

    host = "10.1.1.10 lladdr 02:00:00:00:01:10 dev vlan10"
    _run(gateways, ["ip neigh del " + host])
    _expect(lambda: _paths(resolving, "meta", HOSTS[1][0]), 0, "the host in meta")
    assert _paths(resolving, "meta", "10.1.1.0/24") == 1, "no prefix covers the host"
    _expect_gateway(resolving, "198.51.100.0/24", None)
    _run(gateways, ["ip neigh add %s nud reachable" % host])
    _expect_gateway(resolving, "198.51.100.0/24", "vxlan48")


def _gateway_marks(router, vrf, gateway):
    """Whether zebra's host route to gateway may lead to it, and what bgpd knows of
    that from the answer about the gateway."""
    kind, family = ("ipv6", "ipv6") if ":" in gateway else ("ip", "ipv4")
    route = gateway + ("/128" if ":" in gateway else "/32")
    shown = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (kind, vrf, route), isjson=True
    )
    marks = [
        entry.get("gatewaySource", False) for entry in (shown or {}).get(route, [])
    ]
    table = router.vtysh_cmd("show bgp vrf %s nexthop json" % vrf, isjson=True)
    answer = (table or {}).get(family, {}).get(gateway + " evpn-gateway-ip", {})
    return marks, answer.get("gatewaySource")


def test_gateway_host_route_is_marked(gateways, resolving):
    """The host route that leads to a gateway says so in a tenant without an L3VNI
    as in one with it, and the answer about the gateway has the word."""
    assert gateways.name == "r1"
    for gateway in BEHIND_HOST.values():
        _expect(
            lambda g=gateway: _gateway_marks(resolving, "meta", g),
            ([True], "yes"),
            "the host route of " + gateway,
        )


def _behind_host(r1, r3):
    "The pings to a host behind the gateway that r1 took out of its tunnel."

    def packets():
        rules = json.loads(r1.cmd_raises("nft -j list table inet g"))["nftables"]
        return sum(
            expr["counter"]["packets"]
            for item in rules
            for expr in item.get("rule", {}).get("expr", [])
            if "counter" in expr
        )

    before = packets()
    r3.cmd("ip vrf exec meta ping -c %d -i 0.2 -W 1 198.51.100.1" % PINGS)
    return packets() - before


def test_gateway_needs_the_setting(gateways, resolving):
    "gateway-ip-resolution decides about routes that are there already."
    for mode in ("disabled", "extended", "disabled", None, "disabled", "strict"):
        edits_ok(resolving, _resolve(mode))
        for prefix in BEHIND_HOST:
            _expect_gateway(
                resolving, prefix, None if mode == "disabled" else "vxlan48"
            )
    assert gateways.name == "r1"


def test_gateway_on_a_bridge_domain(gateways, resolving):
    "The gateway is a host of a bridge domain that meta has on r3."
    vpls = {"name": "bd131", "vrf": "meta"}
    vpls["domain"] = [{"name": "dc", "evpn": {"vni": 131}}]
    host = "10.3.0.10 lladdr 02:00:00:00:03:10 dev vlan31"
    _run(
        resolving,
        [
            "bridge vlan add vid 31 dev br48 self",
            "bridge vlan add dev vxlan48 vid 31",
            "bridge vlan add dev vxlan48 vid 31 tunnel_info id 131",
            "ip link add link br48 name vlan31 type vlan id 31",
            "ip link set dev vlan31 master meta",
            "ip address add 10.3.0.1/24 dev vlan31",
            "ip link set dev vlan31 up",
            "ip link add port31 type dummy",
            "ip link set dev port31 master br48",
            "bridge vlan add dev port31 vid 31 pvid untagged",
            "ip link set dev port31 up",
            "bridge fdb add 02:00:00:00:03:10 dev port31 master static vlan 31",
        ],
    )
    try:
        edits_ok(resolving, [("merge", SERVICES, {SERVICES_TOP: {"vpls": [vpls]}})])
        for prefix in BEHIND_BD:
            _expect_gateway(resolving, prefix, None)
        _run(resolving, ["ip neigh add %s nud reachable" % host])
        for prefix in BEHIND_BD:
            _expect_gateway(resolving, prefix, "vlan31")
        _run(resolving, ["ip neigh del " + host])
        for prefix in BEHIND_BD:
            _expect_gateway(resolving, prefix, None)
    finally:
        edits_ok(resolving, [("remove", SERVICES + "/vpls[name='bd131']", None)])
        _run(
            resolving,
            [
                "ip link del dev port31",
                "ip link del dev vlan31",
                "bridge vlan del dev vxlan48 vid 31 tunnel_info id 131",
                "bridge vlan del dev vxlan48 vid 31",
                "bridge vlan del vid 31 dev br48 self",
            ],
        )
    assert gateways.name == "r1"


# The L3VNI goes and comes back


def test_l3vni_and_settings_taken_together(tgen, r3):
    """green's L3VNI and all its settings go in one commit: its prefix is gone
    at r1 and r2's routes are gone in green. All written again, both are
    back."""
    r1 = tgen.gears["r1"]
    edits_ok(r3, _entry("green", GREEN))
    _expect(lambda: _l3vni(r3, 3003), "Up", "the L3VNI 3003")
    _expect(lambda: _type5(r1, OWN["green"]), True, "green's prefix at r1")
    _expect(lambda: _paths(r3, "green", PREFIXES[2][0]), 1, "r2's route in green")
    edits_ok(r3, _entry("green", {}))
    _expect(lambda: _l3vni(r3, 3003), None, "the L3VNI 3003")
    _expect(lambda: _type5(r1, OWN["green"]), False, "green's prefix at r1")
    _expect(lambda: _paths(r3, "green", PREFIXES[2][0]), 0, "r2's route in green")
    edits_ok(r3, _entry("green", GREEN))
    _expect(lambda: _type5(r1, OWN["green"]), True, "green's prefix at r1 again")
    _expect_sent(r3, "green", 2)
    _expect_arrives(tgen, "green", 2)


def test_l3vni_taken_alone(tgen, r3):
    """Only green's L3VNI goes: every setting beside it stays written, green's
    prefix is gone at r1, green keeps r2's routes. The leaf written again,
    green is as before."""
    r1 = tgen.gears["r1"]
    leaf = vrf_xpath("green", "/%s/domain[name='dc']/evpn/l3vni" % L3VPN)
    edits_ok(r3, _entry("green", GREEN))
    _expect(lambda: _l3vni(r3, 3003), "Up", "the L3VNI 3003")
    _expect(lambda: _type5(r1, OWN["green"]), True, "green's prefix at r1")
    before = _written(r3, "green")

    edits_ok(r3, [("remove", leaf, None)])
    without = dict(before)
    del without["l3vni"]
    assert _written(r3, "green") == without
    _expect(lambda: _l3vni(r3, 3003), None, "the L3VNI 3003")
    _expect(lambda: _type5(r1, OWN["green"]), False, "green's prefix at r1")
    for prefix in PREFIXES[2]:
        _expect(lambda p=prefix: _paths(r3, "green", p), 1, "%s in green" % prefix)
    assert _l3vni(r3, 3001) == "Up", "shop's L3VNI moved"

    edits_ok(r3, _entry("green", GREEN))
    _expect(lambda: _type5(r1, OWN["green"]), True, "green's prefix at r1 again")
    _expect_sent(r3, "green", 2)
    _expect_arrives(tgen, "green", 2)


# The Linux VRF and restarts


def test_consumer_before_its_linux_vrf(r3):
    "The entry is there before the Linux VRF, which then goes and comes back."
    bgp = {"autonomous-system": 65000, "router-id": "10.0.0.3"}
    edits = _entry("late", IMPORT_BOTH)
    edits[1][2][VRF_LIST][0]["frr-bgp:bgp"] = bgp
    try:
        edits_ok(r3, edits)
        for _ in range(2):
            _run(r3, _vrf_commands("late", 1010))
            _expect(lambda: _paths(r3, "late", PREFIXES[1][0]), 1, "r1's route in late")
            _run(r3, ["ip link del dev late"])
            _expect(lambda: _paths(r3, "late", PREFIXES[1][0]), 0, "late has no VRF")
    finally:
        edits_ok(r3, [("remove", vrf_xpath("late"), None)])


def test_consumer_vrf_renamed(r3):
    """The kernel gives the Linux VRF another name while it is up: the entry of the
    old name has no VRF, that of the new one takes the routes, and back."""
    names = ("late", "later")
    edits = []
    for name in names:
        entry = _entry(name, IMPORT_BOTH)
        entry[1][2][VRF_LIST][0]["frr-bgp:bgp"] = {
            "autonomous-system": 65000,
            "router-id": "10.0.0.3",
        }
        edits += entry
    try:
        edits_ok(r3, edits)
        _run(r3, _vrf_commands("late", 1010))
        _expect_sent(r3, "late", 1)
        for old, new in (names, names[::-1]):
            _run(r3, ["ip link set dev %s name %s" % (old, new)])
            _expect_sent(r3, new, 1)
            for prefix in PREFIXES[1]:
                _expect(
                    lambda v=old, p=prefix: _paths(r3, v, p), 0, old + " has no VRF"
                )
        _run(r3, ["ip link del dev late"])
        _expect(lambda: _paths(r3, "late", PREFIXES[1][0]), 0, "late has no VRF")
    finally:
        for name in names:
            r3.cmd("ip link del dev " + name)
        edits_ok(r3, [("remove", vrf_xpath(name), None) for name in names])


def _restart(tgen, daemon):
    kill_router_daemons(tgen, "r3", [daemon])
    start_router_daemons(tgen, "r3", [daemon])


def test_leaked_routes_after_a_restart_of_zebra(tgen, r3):
    "A new zebra gets the routes of gleak, which has no L3VNI, from bgpd."
    _expect_sent(r3, "gleak", 2)
    _restart(tgen, "zebra")
    _expect_sent(r3, "green", 2)
    _expect_sent(r3, "gleak", 2)
    _expect_arrives(tgen, "gleak", 2)


@pytest.mark.parametrize("daemon", ["zebra", "bgpd"])
def test_consumer_after_a_restart(tgen, r3, daemon):
    "meta's routes are in zebra again after a restart."
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    _restart(tgen, daemon)
    for prefix in PREFIXES[1]:
        _expect(lambda p=prefix: _paths(r3, "meta", p), 1, "%s in meta" % prefix, 90)
    _expect_sent(r3, "meta", 1)


GR_MODE = "/frr-bgp:bgp/all-instances/graceful-restart/mode"


def _meta_forwards(tgen, r3):
    "What zebra has of r1's prefixes in meta, and what arrives of the pings to them."
    routes = [_zebra_route(r3, "meta", prefix) for prefix in PREFIXES[1]]
    return routes, _arrived(tgen, "meta", 1)


META_FORWARDS = ([SENT] * len(PREFIXES[1]), {"ipv4": PINGS, "ipv6": PINGS})


@pytest.mark.parametrize(
    "end", [stop_router_daemons, kill_router_daemons], ids=["stop", "kill"]
)
def test_consumer_kept_without_bgpd(tgen, r3, end):
    """With graceful restart meta's packets go on while bgpd is away, whether it was
    stopped or killed, and its routes are there when it is back."""
    edits_ok(
        r3,
        _entry("meta", IMPORT_BOTH)
        + [("merge", GR_MODE, {"frr-bgp:mode": "restarter"})],
    )
    try:
        _expect(lambda: _meta_forwards(tgen, r3), META_FORWARDS, "meta before")
        end(tgen, "r3", ["bgpd"])
        # each look sends pings for about two seconds
        try:
            for look in range(4):
                got = _meta_forwards(tgen, r3)
                assert got == META_FORWARDS, "without bgpd, look %d: %s" % (look, got)
        finally:
            start_router_daemons(tgen, "r3", ["bgpd"])
        for prefix in PREFIXES[1]:
            _expect(lambda p=prefix: _paths(r3, "meta", p), 1, prefix + " in meta", 90)
        _expect(lambda: _meta_forwards(tgen, r3), META_FORWARDS, "meta after")
    finally:
        edits_ok(r3, [("remove", GR_MODE, None)])


def test_consumer_ends_with_bgpd(tgen, r3):
    "Without graceful restart meta has no route left when bgpd was stopped."
    edits_ok(r3, _entry("meta", IMPORT_BOTH))
    _expect_sent(r3, "meta", 1)
    stop_router_daemons(tgen, "r3", ["bgpd"])
    try:
        for prefix in PREFIXES[1]:
            _expect(lambda p=prefix: _zebra_route(r3, "meta", p), None, prefix)
    finally:
        start_router_daemons(tgen, "r3", ["bgpd"])
    _expect_sent(r3, "meta", 1)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
