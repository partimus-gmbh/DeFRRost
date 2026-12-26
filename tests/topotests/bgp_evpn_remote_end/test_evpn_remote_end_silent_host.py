#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_evpn_remote_end_silent_host.py
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The bridge domain bd100 of pe1 stops to serve and serves again in one go, before
zebra has a turn for the rows of its bridge. The host hs of the segment does not
speak meanwhile and has nothing to say later: that it is there says its row in the
kernel's bridge alone, and zebra has written that one. The row stays, zebra reads
it and pe4 has the route of pe1 again.

zebra is held while the kernel takes the bridge domain away and gives it back, so
it reads both at once.
"""

import json
import os
import re
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_neigh_rows"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topolog import logger
from neigh_rows_common import put_row, rows
from remote_end_common import (
    IPS,
    MACS,
    SVI,
    arrived,
    begin,
    expect,
    keeps,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# the RD of pe1's bd100
RD = "10.0.0.1:100"
# what the kernel does to bd100, and the undoing
WAYS = {
    "tenant": ["ip link set %s master t2", "ip link set %s master t1"],
    "device": ["ip link set vxlan100 down", "ip link set vxlan100 up"],
    "vlan": [
        "bridge vlan del vid 100 dev vxlan100",
        "bridge vlan add vid 100 dev vxlan100",
        "bridge vlan add vid 100 dev vxlan100 tunnel_info id 100",
    ],
}


TENANT = "/frr-services:services/vpls[name='bd100']/vrf"


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    yield from start(request.module)


@pytest.fixture(scope="module", name="pe1")
def fixture_pe1(tgen):
    "The VRF t2 of the tenant T2 beside T1"
    pe1 = tgen.gears["pe1"]
    pe1.cmd_raises("ip link add t2 type vrf table 1002")
    pe1.cmd_raises("ip link set t2 up")
    edit_ok(
        pe1,
        "merge",
        "/frr-vrf:vrf[name='T2']",
        {"frr-vrf:vrf": [{"name": "T2", "type": "tenant", "linux-vrf": "t2"}]},
    )
    return pe1


def row(pe1):
    "The port and the state of hs in the kernel's bridge, None without a row"
    for entry in json.loads(pe1.cmd_raises("bridge -j fdb show br vb100 vlan 100")):
        if entry["mac"] == MACS["hs"]:
            return entry["ifname"], entry.get("state", "")
    return None


def told(pe4):
    "Whether pe4 has a route of pe1 for hs"
    out = json.loads(pe4.vtysh_cmd("show bgp l2vpn evpn route type macip json"))
    return any("[%s]" % MACS["hs"] in key for key in out.get(RD, {}))


def zebra_log(pe1, since=0):
    path = os.path.join(pe1.logdir, "pe1", "zebra.log")
    with open(path, encoding="utf-8", errors="replace") as log:
        return log.read().splitlines()[since:]


def words_of(pe1, since):
    "What zebra logs of bd100, and what it asks of the row of hs, in their order"
    found = []
    for line in zebra_log(pe1, since):
        stands = re.search(r"L2-VNI 100: .*, ([\w-]+)$", line)
        asked = re.search(r"bridge row of MAC %s .*: (\w+) port" % MACS["hs"], line)
        if stands:
            found.append(stands.group(1))
        elif asked:
            found.append("row " + asked.group(1))
    return found


def serves_again(pe1, way):
    "What zebra logs of bd100 and of the row of hs while it reads both changes at once"
    commands = [x % SVI["pe1"] if "%s" in x else x for x in WAYS[way]]
    since = len(zebra_log(pe1))
    zebra = pe1.claim_locked_pidfile("/var/run/frr/zebra.pid")
    assert zebra is not None, "zebra does not run on pe1"
    assert zebra.signal(signal.SIGSTOP), "zebra on pe1 exited"
    try:
        for command in commands:
            pe1.cmd_raises(command)
    finally:
        assert zebra.signal(signal.SIGCONT), "zebra on pe1 exited"

    def turned():
        words = words_of(pe1, since)
        return "up" in words and any(x.startswith("row") for x in words)

    expect(turned, True, "bd100 serves again and the row had its turn")
    return words_of(pe1, since)


@pytest.mark.parametrize("way", list(WAYS))
def test_silent_host_is_found_again(tgen, pe1, way):
    begin()
    pe4 = tgen.gears["pe4"]
    arrived("h4", "hs")
    expect(lambda: told(pe4), True, "a route of pe1 for hs at pe4")
    # zebra's own row: a peer of the segment has hs too
    expect(lambda: row(pe1), ("hostbond1", "static"), "the row of hs at pe1")

    words = serves_again(pe1, way)
    logger.info("bd100 and the row of hs: %s", words)
    first = next(at for at, word in enumerate(words) if word.startswith("row"))
    # the VLAN goes and comes in one look of zebra's: bd100 is only said again
    gone = way == "vlan" or set(words[:first]) != {"up"}
    assert first and words[first - 1] == "up" and gone, (
        "the row had its turn before bd100 served again: %s" % words
    )
    topotest.sleep(2, "pe4 has heard the end of the routes")
    topotest.expect_within(
        lambda: (told(pe4), (row(pe1) or [None])[0]),
        (True, "hostbond1"),
        30,
        "pe4 has a route of pe1 for hs, and pe1 the row of hs",
    )
    assert "row none" not in words, "zebra deleted the row of hs unread: %s" % words
    assert arrived("hs", "h4") == 3, "frames of h4 at hs"


def test_silent_host_moves_with_its_tenant(tgen, pe1):
    """The configuration takes bd100 to T2 and its SVI follows, then both go back.
    The first change ends the hosts, the second one lets bd100 serve again."""
    begin()
    pe4 = tgen.gears["pe4"]
    arrived("h4", "hs")
    expect(lambda: told(pe4), True, "a route of pe1 for hs at pe4")
    expect(lambda: row(pe1), ("hostbond1", "static"), "the row of hs at pe1")

    for vrf in ("t2", "t1"):
        since = len(zebra_log(pe1))
        edit_ok(pe1, "replace", TENANT, {"frr-services:vrf": vrf.upper()})
        pe1.cmd_raises("ip link set %s master %s" % (SVI["pe1"], vrf))
        topotest.sleep(2, "pe4 has heard the end of the routes")
        topotest.expect_within(
            lambda: (told(pe4), (row(pe1) or [None])[0]),
            (True, "hostbond1"),
            30,
            "in %s: pe4 has a route of pe1 for hs, and pe1 the row of hs" % vrf,
        )
        words = words_of(pe1, since)
        assert "row none" not in words, "zebra deleted the row of hs unread: %s" % words
    expect(lambda: arrived("hs", "h4"), 3, "frames of h4 at hs", count=5)


@pytest.fixture(scope="module", name="addresses")
def fixture_addresses(tgen, pe1):
    "hs has an IPv6 address too, it says nothing by itself"
    for pe, dev in ((pe1, SVI["pe1"]), (tgen.gears["pe2"], "br100")):
        pe.cmd_raises("ip -6 addr add fd00:100::1/64 dev %s nodad" % dev)
        # the kernel asks a neighbor that it has from its link-local address
        pe.cmd_raises("ip -6 addr add fe80::1/64 dev %s nodad" % dev)
    hs = tgen.gears["hs"]
    hs.cmd_raises("ip link set bond addrgenmode none")
    hs.cmd_raises(
        "sysctl -w net.ipv6.conf.all.disable_ipv6=0"
        " net.ipv6.conf.bond.disable_ipv6=0 net.ipv6.conf.bond.accept_ra=0"
    )
    has_addresses(hs, True)
    # it does not ask for its gateway either
    for gateway in ("10.10.100.1", "fd00:100::1"):
        hs.cmd_raises(
            "ip neigh replace %s lladdr 00:00:5e:00:64:01 dev bond nud permanent"
            % gateway
        )
    return hs


def has_addresses(hs, there):
    for command in (
        "ip addr %s 10.10.100.60/24",
        "ip -6 addr %s fd00:100::60/64 nodad",
    ):
        hs.cmd_raises((command + " dev bond") % ("replace" if there else "del"))
    if there:
        hs.cmd_raises("ip route replace default via 10.10.100.1")


def kinds(pe, rd=RD):
    "The routes of pe1 for hs that pe has: the MAC, and with which address"
    out = json.loads(pe.vtysh_cmd("show bgp l2vpn evpn route type macip json"))
    return sorted(
        "IPv4" if "]:[32]:[" in key else "IPv6" if "]:[128]:[" in key else "MAC"
        for key in out.get(rd, {})
        if "[%s]" % MACS["hs"] in key
    )


def said(hs):
    """The packets that hs has sent by itself. Its answers do not count: one to
    an ARP request is no IP packet, one to a neighbor solicitation is told apart"""
    lines = hs.cmd_raises("cat /proc/net/snmp").splitlines()
    names, values = [line.split() for line in lines if line.startswith("Ip:")]
    ipv4 = int(dict(zip(names, values))["OutRequests"])
    ipv6 = dict(
        line.split() for line in hs.cmd_raises("cat /proc/net/snmp6").splitlines()
    )
    return (
        ipv4 + int(ipv6["Ip6OutRequests"]) - int(ipv6["Icmp6OutNeighborAdvertisements"])
    )


def all_known(pe1, pe4, hs):
    "pe4 has the three routes of pe1 for hs, and hs says nothing any more"
    every = ["IPv4", "IPv6", "MAC"]

    def asked():
        "pe1 has the neighbors: hs answers"
        arrived("h4", "hs")
        for address in (IPS["hs"], "fd00:100::60"):
            pe1.cmd("ip vrf exec t1 ping -c 1 -W 1 %s" % address)
        return kinds(pe4)

    expect(asked, every, "the routes of pe1 for hs at pe4")
    topotest.sleep(8, "the kernels have probed the entries that were used")
    expect(lambda: kinds(pe4), every, "the routes of pe1 for hs at pe4")
    return every, said(hs)


@pytest.mark.parametrize("way", ["tenant", "device"])
def test_silent_host_keeps_its_addresses(tgen, pe1, addresses, way):
    """bd100 is withdrawn and serves again, and nothing happens to its SVI: the
    tenant of the configuration goes away and comes back, or the VXLAN device goes
    down and up. The kernel has the neighbors of hs all the time, so pe4 has its
    routes with the addresses again and hs has said nothing."""
    begin()
    pe4 = tgen.gears["pe4"]
    every, before = all_known(pe1, pe4, addresses)
    if way == "tenant":
        for tenant in ("T2", "T1"):
            edit_ok(pe1, "replace", TENANT, {"frr-services:vrf": tenant})
            topotest.sleep(2, "bd100 is in %s" % tenant)
    else:
        for state in ("down", "up"):
            pe1.cmd_raises("ip link set vxlan100 %s" % state)
            topotest.sleep(2, "vxlan100 is %s" % state)
    topotest.expect_within(
        lambda: kinds(pe4), every, 30, "pe4 has the routes of pe1 for hs again"
    )
    assert said(addresses) == before, "hs was not silent"


def neighbors(pe1):
    "The rows that pe1's kernel has for the addresses of hs on the SVI"
    found = rows(pe1, SVI["pe1"])
    return {ip: entry for ip, entry in found.items() if entry["mac"] == MACS["hs"]}


@pytest.fixture(name="put_back")
def fixture_put_back(tgen, addresses):
    "Behind a test hs has its addresses again, and pe2 speaks for it"
    yield
    has_addresses(addresses, True)
    tgen.gears["pe2"].cmd_raises("ip link set vxlan100 up")


@pytest.mark.parametrize("way", ["tenant", "zebra"])
def test_host_that_left_meanwhile(tgen, pe1, addresses, put_back, way):
    """The addresses of hs go, then bd100 is withdrawn, or while there is no zebra.
    pe2 does not speak for hs any more either. Nobody tells pe1, whose kernel has
    the neighbors: it asks, and pe1 has no route with an address of hs when bd100
    serves again."""
    begin()
    pe2, pe4 = tgen.gears["pe2"], tgen.gears["pe4"]
    all_known(pe1, pe4, addresses)
    if way == "tenant":
        has_addresses(addresses, False)
        edit_ok(pe1, "replace", TENANT, {"frr-services:vrf": "T2"})
        pe2.cmd_raises("ip link set vxlan100 down")
        edit_ok(pe1, "replace", TENANT, {"frr-services:vrf": "T1"})
    else:
        pe1.killDaemons(["zebra"])
        has_addresses(addresses, False)
        pe2.cmd_raises("ip link set vxlan100 down")
        left = neighbors(pe1)
        assert len(left) == 2 and all(entry["valid"] for entry in left.values()), left
        # the kernels of this topology take a host that has answered for hours
        for ip, entry in left.items():
            put_row(pe1, SVI["pe1"], ip, dict(entry, state="STALE"))
        pe1.startDaemons(["zebra"])
        config_loads_ok(pe1)
    expect(lambda: kinds(pe4), ["MAC"], "the routes of pe1 for hs at pe4", count=90)
    # a row of the zebra before waits for its route for the time of the start
    expect(lambda: neighbors(pe1), {}, "the neighbors of hs at pe1", count=150)
    keeps(lambda: kinds(pe4), ["MAC"], "the routes of pe1 for hs at pe4", reads=10)


@pytest.fixture(name="bd200")
def fixture_bd200(pe1):
    """A bridge domain that gets the VLAN 100 of pe1's bridge and the SVI of bd100,
    which goes to the VLAN 200 and an SVI of its own. The devices are made by the
    test: begin() reads all that are there"""
    vpls = "/frr-services:services/vpls[name='bd200']"

    def made():
        lines = [
            "bridge vlan add dev vb100 vid 200 self",
            "ip link add link vb100 name svi200 type vlan id 200",
            "ip link set svi200 addrgenmode none",
            "ip link set svi200 master t1",
            "ip link set svi200 up",
            "ip link add vxlan200 type vxlan dstport 20200 local 10.0.0.1 nolearning"
            " external",
            "ip link set vxlan200 master vb100 addrgenmode none",
            "bridge vlan del vid 100 dev vxlan200",
            "bridge link set dev vxlan200 vlan_tunnel on learning off neigh_suppress on",
            "ip link set vxlan200 up",
        ]
        pe1.cmd_raises(" && ".join(lines))
        evpn = {"name": "dc", "evpn": {"vni": 200}}
        entry = {"name": "bd200", "vrf": "T1", "domain": [evpn]}
        edit_ok(pe1, "merge", vpls, {"frr-services:vpls": [entry]})

    def moves():
        pe1.cmd_raises("bridge vlan del vid 100 dev vxlan100")
        for dev, vid, vni in (("vxlan100", 200, 100), ("vxlan200", 100, 200)):
            pe1.cmd_raises("bridge vlan add vid %d dev %s" % (vid, dev))
            pe1.cmd_raises(
                "bridge vlan add vid %d dev %s tunnel_info id %d" % (vid, dev, vni)
            )

    yield made, moves
    edit_ok(pe1, "remove", vpls)
    pe1.cmd("ip link del vxlan200; ip link del svi200")
    pe1.cmd(
        "bridge vlan del vid 200 dev vxlan100; bridge vlan del vid 200 dev vb100 self"
    )
    pe1.cmd("bridge vlan add vid 100 dev vxlan100")
    pe1.cmd("bridge vlan add vid 100 dev vxlan100 tunnel_info id 100")


@pytest.mark.parametrize("there", [True, False], ids=["there", "away"])
def test_another_domain_gets_the_svi(tgen, pe1, addresses, put_back, bd200, there):
    """bd200 gets the VLAN and the SVI of bd100. Whoever is in the VLAN is a host of
    bd200 now: hs if it answers there. pe1 does not take the neighbors that bd100
    had on the SVI for hosts of bd200 when nobody answers."""
    begin()
    made, moves = bd200
    made()
    every, _ = all_known(pe1, tgen.gears["pe4"], addresses)
    if not there:
        has_addresses(addresses, False)
    moves()
    want = every if there else ["MAC"]
    expect(lambda: kinds(pe1, "10.0.0.1:200"), want, "the routes of bd200 for hs")
    if not there:
        expect(lambda: neighbors(pe1), {}, "the neighbors of hs at pe1")
    keeps(lambda: kinds(pe1, "10.0.0.1:200"), want, "the routes of bd200 for hs")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
