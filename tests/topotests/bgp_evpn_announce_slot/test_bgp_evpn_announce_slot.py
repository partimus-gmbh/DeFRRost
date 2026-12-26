#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What bgpd tells zebra of a host whose route changes more than once before
bgpd's queue to zebra is served.

bgpd takes every UPDATE it has read in one turn and serves the queue after
it. The speaker beside pe1 sends its UPDATEs in one write, so a route of a
host is there and gone again before zebra hears of it. After that zebra and
bgpd have to hold the same: a host zebra has as a local one is a route of
bgpd, and a host no route is there for is no entry of zebra.

pe1 is a VTEP with VNI 100 in the VLAN 100 of a VLAN-aware bridge. The bond
hostbond1 is an Ethernet segment, host1 is a port without one.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_feed, topotest
from lib import evpn_wire as wire
from lib.evpn_segment import carry_vni
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

ASN = 65000
VNI = 100
PE1 = "10.0.1.1"
SPEAKER = "10.0.1.2"
RDS = [SPEAKER + ":1", SPEAKER + ":2"]
# so many routes that bgpd has them in its queue to zebra for a while
MANY = 20000
ZEBRA_PID = "/var/run/frr/zebra.pid"
PORTS = {"port": "host1", "segment": "hostbond1"}


def build_topo(tgen):
    "pe1 and the speaker on one link."
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.add_router("pe1"))
    switch.add_link(tgen.add_host("speaker", SPEAKER + "/24", "via " + PE1))


def add_devices(router):
    "The bridge with the VXLAN device, both ports and the SVI, in VLAN 100."
    for command in (
        "ip link add l2 type vrf table 100",
        "ip link set l2 up",
        "ip link add bridge type bridge stp_state 0 vlan_filtering 1",
        "ip link set bridge type bridge mcast_snooping 0",
        "ip link set bridge up",
        "bridge vlan add vid 100 dev bridge self",
        "ip link add vlan100 link bridge type vlan id 100",
        "ip link set vlan100 master l2",
        "ip link set vlan100 up",
        "ip addr add 192.0.2.1/24 dev vlan100",
        "ip addr add 2001:db8:100::1/64 dev vlan100 nodad",
        "ip link add vx100 type vxlan dstport 4789 local %s nolearning external vnifilter"
        % PE1,
        "ip link add hostbond1 type bond mode active-backup",
        "ip link add member1 type dummy",
        "ip link set member1 master hostbond1",
        "ip link set member1 up",
        "ip link add host1 type dummy",
    ):
        router.cmd_raises(command)
    for port in ("vx100", "hostbond1", "host1"):
        router.cmd_raises("ip link set %s master bridge" % port)
        router.cmd_raises("bridge vlan del vid 1 dev %s" % port)
        if port != "vx100":
            router.cmd_raises("bridge vlan add vid 100 dev %s pvid untagged" % port)
        router.cmd_raises("ip link set %s up" % port)
    carry_vni(router, "vx100", 100, 100)


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    pe1 = tgen.gears["pe1"]
    add_devices(pe1)
    pe1.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module", name="feed")
def fixture_feed(tgen):
    "The speaker, its session with pe1 up."
    config_loads_ok(tgen.gears["pe1"])
    feed = bgp_feed.Feed(tgen.gears["speaker"], SPEAKER, PE1, ASN)
    expect(check_session, tgen.gears["pe1"])
    yield feed
    feed.stop()


def expect(check, *args, count=60):
    "Run check(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: check(*args), None, count=count, wait=1)
    assert result is None, result


def check_session(router):
    "The session with the speaker is up."
    out = router.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    return topotest.json_cmp(out, {"peers": {SPEAKER: {"state": "Established"}}})


# what the speaker sends


def route(mac, ip, rd=RDS[0]):
    "The NLRI of the MAC/IP route of a host behind the speaker."
    return wire.type2_nlri(rd, mac, ip, label1=VNI)


def announce(routes, seq):
    "The UPDATE of routes with the sequence number seq."
    targets = (wire.rt_ec(ASN, VNI), wire.encap_ec(), wire.mm_ec(seq))
    return bgp_feed._reach(  # pylint: disable=W0212
        25, 70, SPEAKER, routes, local_pref=100, targets=targets
    )


def withdraw(routes):
    "The UPDATE that withdraws routes."
    return bgp_feed._unreach(25, 70, routes)  # pylint: disable=W0212


# what pe1 holds


def zebra_type(pe1, mac, ip):
    "Whether the host is a local or a remote entry of zebra, None without one."
    if ip:
        out = pe1.vtysh_cmd("show evpn arp-cache vni 100 ip %s json" % ip, isjson=True)
        return out.get("type")
    out = pe1.vtysh_cmd("show evpn mac vni 100 mac %s json" % mac, isjson=True)
    return out.get(mac, {}).get("type")


def bgpd_type(pe1, mac, ip):
    "Whether bgpd's best route of the host is its own or the speaker's."
    host = "mac %s" % mac + (" ip %s" % ip if ip else "")
    out = pe1.vtysh_cmd("show bgp l2vpn evpn route vni 100 %s json" % host, isjson=True)
    best = [
        path
        for paths in out.get("paths", [])
        for path in (paths if isinstance(paths, list) else [paths])
        if path.get("bestpath", {}).get("overall")
    ]
    if not best:
        return None
    return "local" if best[0].get("local") else "remote"


def check_host(pe1, mac, ip, want):
    "zebra and bgpd both have the host as want."
    got = {"zebra": zebra_type(pe1, mac, ip), "bgpd": bgpd_type(pe1, mac, ip)}
    return None if got == {"zebra": want, "bgpd": want} else got


def check_agree(pe1, mac, ip):
    """The MAC, and the address if the host has one, are zebra's local entry
    and bgpd's own route, or neither."""
    got = {
        address or mac: (zebra_type(pe1, mac, address), bgpd_type(pe1, mac, address))
        for address in {None, ip}
    }
    wrong = {key: pair for key, pair in got.items() if pair[0] != pair[1]}
    return "zebra and bgpd: %s" % wrong if wrong else None


def host_speaks(pe1, port, mac, ip):
    "The kernel learns the host at port."
    pe1.cmd_raises(
        "bridge fdb replace %s dev %s master dynamic vlan 100" % (mac, PORTS[port])
    )
    if ip:
        pe1.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan100 nud reachable" % (ip, mac)
        )


def send_and_wait(pe1, feed, marker, *messages):
    """Send messages in one write and wait until zebra has taken what bgpd
    makes of them: the route of the MAC marker is the last of them."""
    end = announce([route(marker, None)], 0)
    feed.send(b"".join(messages) + end)
    expect(check_host, pe1, marker, None, "remote")


@pytest.mark.parametrize("ip", [None, "192.0.2.", "2001:db8:100::"], ids=str)
@pytest.mark.parametrize("port", list(PORTS))
def test_host_lost_to_a_route_that_goes_at_once(tgen, feed, port, ip):
    """A host of pe1 is with the speaker for the time of two UPDATEs: pe1
    does not keep an entry of the host that it has no route for."""
    pe1 = tgen.gears["pe1"]
    number = 10 * (1 + list(PORTS).index(port))
    number += [None, "192.0.2.", "2001:db8:100::"].index(ip)
    mac = "00:00:5e:00:53:%02x" % number
    ip = ip and ip + str(number)
    routes = [route(mac, None)] + ([route(mac, ip)] if ip else [])

    host_speaks(pe1, port, mac, ip)
    expect(check_host, pe1, mac, None, "local")
    expect(check_host, pe1, mac, ip, "local")

    send_and_wait(
        pe1,
        feed,
        "00:00:5e:00:53:%02x" % (number + 0x80),
        announce(routes, 1),
        withdraw(routes),
    )
    expect(check_agree, pe1, mac, ip, count=20)

    host_speaks(pe1, port, mac, ip)
    expect(check_host, pe1, mac, None, "local")
    expect(check_host, pe1, mac, ip, "local")


@pytest.mark.parametrize("ip", ["192.0.2.60", "2001:db8:100::60"])
def test_address_lost_to_a_route_that_goes_at_once(tgen, feed, ip):
    """The speaker has an address with one MAC, then with another one for the
    time of an UPDATE, and withdraws both: zebra does not keep the first."""
    pe1 = tgen.gears["pe1"]
    number = 0x30 if "." in ip else 0x40
    macs = ["00:00:5e:00:53:%02x" % (number + index) for index in (0, 1)]
    first, second = (route(mac, ip, rd) for mac, rd in zip(macs, RDS))

    feed.send(announce([first], 0))
    expect(check_host, pe1, macs[0], ip, "remote")

    send_and_wait(
        pe1,
        feed,
        "00:00:5e:00:53:%02x" % (number + 0x80),
        announce([second], 1),
        withdraw([first, second]),
    )
    expect(check_host, pe1, macs[0], ip, None)
    expect(check_host, pe1, macs[1], ip, None)


def check_best_mac(pe1, ip, mac):
    "bgpd's best route for the address is the one with mac."
    command = "show bgp l2vpn evpn route vni 100 mac %s ip %s json" % (mac, ip)
    out = pe1.vtysh_cmd(command, isjson=True, daemon="bgpd")
    best = [p for paths in out.get("paths", []) for p in paths if p.get("bestpath")]
    return None if best else out


def router_flag(pe1, ip, want):
    "Whether zebra's neighbor ip answers as a router is want."
    out = pe1.vtysh_cmd("show evpn arp-cache vni 100 ip %s json" % ip, isjson=True)
    return None if out.get("routerFlag") == want else out


def test_host_heard_while_its_address_changes_the_mac(tgen, feed):
    """The speaker has an address with one MAC, then with another one, and pe1
    hears a host of its own with the address before zebra was told of that: the
    queue is long. bgpd takes the second route back then, and zebra must not
    keep the first one. Nothing shows it while the host is there. When the host
    is gone too, a setting that zebra applies to every route it has of bgpd
    would bring it back."""
    pe1 = tgen.gears["pe1"]
    ip, other_ip = "2001:db8:100::50", "2001:db8:100::51"
    own, first, second, other, marker = (
        "00:00:5e:00:53:%02x" % number for number in (0x50, 0x51, 0x52, 0x53, 0xD0)
    )
    routes = [route(mac, ip, rd) for mac, rd in zip((first, second), RDS)]
    many = [route("02:00:00:00:%02x:%02x" % divmod(n, 256), None) for n in range(MANY)]
    messages = [announce(many[n : n + 100], 0) for n in range(0, MANY, 100)]
    flag = (
        "/frr-services:services/vpls[name='bd100']/domain[name='dc']"
        "/evpn/arp-nd-community/default-router-flag"
    )

    feed.send(announce([route(other, None), route(other, other_ip)], 0))
    feed.send(announce(routes[:1], 0))
    expect(check_host, pe1, other, other_ip, "remote")
    expect(check_host, pe1, first, ip, "remote")
    assert pe1.signal_locked_pidfile(ZEBRA_PID, signal.SIGSTOP)
    try:
        host_speaks(pe1, "port", own, ip)
        for n in range(0, len(messages), 10):
            feed.send(b"".join(messages[n : n + 10]))
        feed.send(announce(routes[1:], 0) + withdraw(routes[:1]))
        expect(lambda: check_best_mac(pe1, ip, second))
    finally:
        assert pe1.signal_locked_pidfile(ZEBRA_PID, signal.SIGCONT)
    send_and_wait(pe1, feed, marker, withdraw(routes[1:]))
    expect(check_host, pe1, own, ip, "local")

    pe1.cmd_raises("ip neigh del %s dev vlan100" % ip)
    pe1.cmd_raises("bridge fdb del %s dev host1 master vlan 100" % own)
    expect(check_host, pe1, own, ip, None)
    expect(router_flag, pe1, other_ip, False)
    edit_ok(pe1, "merge", flag, {"frr-services:default-router-flag": "router"})
    expect(router_flag, pe1, other_ip, True)
    assert zebra_type(pe1, first, ip) is None
    edit_ok(pe1, "remove", flag)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
