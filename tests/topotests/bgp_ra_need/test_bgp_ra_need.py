#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
zebra sends router advertisements for bgpd on exactly the interfaces where a
neighbor of bgpd needs them: the interface of an unnumbered neighbor, and the
interfaces over which the address of a numbered IPv6 neighbor with the
extended next hop capability resolves.

    r1-eth0  2001:db8:1::1/64
    r1-eth1  2001:db8:2::1/64
    r1-eth2  2001:db8:3::1/64
    r1-eth3  2001:db8:4::1/64, the operator has router advertisements on
    r1-eth4  2001:db8:5::1/64, under the device of a virtual router

r1 is alone: what a neighbor needs does not depend on its session. What bgpd
asked for is "bgpRAConfigured" of an interface in zebra. bgpd reaches zebra
through zapi_relay.py, which can lose the connection while both run on.

The settings, each with its states:
- router-advertisement-on-interface-neighbors unset, true and false, before
  the neighbor and changed under it, for both kinds of neighbor
- extended-next-hop of a numbered neighbor unset, true and false, of an
  unnumbered one unset and true (false is refused there)
- the operator's own advertisements on an interface off and on

vrrpd asks zebra for advertisements too, on the device of an IPv6 virtual
router while that is master. What one of the two asks for does not end what
the other one asked for.
"""

import json
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config, datastore, edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

BGP = vrf_xpath("default", "/frr-bgp:bgp")
SETTING = "router-advertisement-on-interface-neighbors"

ETH0, ETH1, ETH2 = "r1-eth0", "r1-eth1", "r1-eth2"
# the operator has it advertised on as well
OPERATOR = "r1-eth3"
# numbered neighbors, two on the link of r1-eth0 and one behind a route
NUMBERED, SECOND, REMOTE = "2001:db8:1::2", "2001:db8:1::3", "2001:db8:9::9"

# a neighbor on the link of r1-eth2 without extended next hop
PLAIN = "2001:db8:3::2"

# the device of the virtual router and the interface it is on
VIRTUAL, VIRTUAL_LINK = "r1-vrrp6-5", "r1-eth4"
VRID = 5
VIRTUAL_ADDRESS = "2001:db8:5::fe"
# bgpd ends what an earlier bgpd left when it runs for 30 seconds
SETTLED = 30
# how long zebra waits for a bgpd with graceful restart, in seconds
STALE = 20

RELAY_SOCKET = "/var/run/frr/zapi-relay.sock"
RELAY = {}


def setup_module(mod):
    tgen = Topogen({"s%d" % number: ("r1",) for number in range(1, 6)}, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    RELAY["process"] = r1.popen(
        [
            sys.executable,
            os.path.join(CWD, "zapi_relay.py"),
            RELAY_SOCKET,
            "/var/run/frr/zserv.api",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert relay_says() == "join"
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        extra_daemons=[("bgpd", "--model -z " + RELAY_SOCKET), "vrrpd"],
    )
    tgen.start_router()


def teardown_module(mod):
    if "process" in RELAY:
        RELAY["process"].stdin.close()
        RELAY["process"].wait()
    get_topogen().stop_topology()


def relay_says():
    return RELAY["process"].stdout.readline().strip()


def relay(command):
    "The relay did command: cut or join."
    stdin = RELAY["process"].stdin
    stdin.write(command + "\n")
    stdin.flush()
    assert relay_says() == command


def expect(func, count=40):
    "Poll func until it returns None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


def stays(func, seconds):
    "func returns None now and each second until seconds have passed."
    end = time.monotonic() + seconds

    def held():
        found = func()
        assert found is None, found
        return time.monotonic() >= end

    done, _ = topotest.run_and_expect(held, True, count=2 * seconds + 60, wait=1)
    assert done, "not watched for {} seconds".format(seconds)


#
# What r1 shows
#


def interfaces(r1):
    return json.loads(r1.vtysh_cmd("show interface json"))


def advertised(r1):
    "The interfaces on which zebra sends router advertisements for bgpd."
    return {
        name
        for name, interface in interfaces(r1).items()
        if interface.get("bgpRAConfigured")
    }


def advertises_on(r1, *wanted):
    found = advertised(r1)
    if found == set(wanted):
        return None
    return "advertised on {}, wanted {}".format(sorted(found), sorted(wanted))


def starts_on(r1, interface):
    "None when interface is one of those bgpd asked for."
    return None if interface in advertised(r1) else interface + " is not advertised on"


def tracked(r1, address):
    "None when zebra has a registration of address by bgpd."
    nht = json.loads(r1.vtysh_cmd("show ipv6 nht json"))
    entry = nht["default"]["ipv6"].get(address)
    return None if entry else address + " is not registered"


def resolved(r1, address):
    """None when bgpd has the answer about the address of a neighbor, which
    starts the advertisements for a numbered one."""
    entries = json.loads(r1.vtysh_cmd("show bgp nexthop json"))["ipv6"]
    found = [entry for entry in entries.values() if entry.get("peer") == address]
    if [entry["valid"] for entry in found] == [True]:
        return None
    return "{}: {}".format(address, found)


def advertises(r1, interface):
    "Whether zebra advertises on interface, for whomever."
    return "ndRouterAdvertisementsSent" in interfaces(r1)[interface]


def goes_on(r1, interface):
    "None when zebra advertises on interface, for whomever."
    return None if advertises(r1, interface) else "nothing sent on " + interface


def ended(r1, interface):
    "None when zebra does not advertise on interface, for nobody."
    return "still sent on " + interface if advertises(r1, interface) else None


def zebra_log(r1):
    return r1.net.getLog("log", "zebra") or ""


def stops(r1, interface, since):
    "What bgpd asked zebra to stop on interface after the first since octets of its log."
    index = interfaces(r1)[interface]["index"]
    asked = "IF %d RA disable from client bgp," % index
    return [line for line in zebra_log(r1)[since:].splitlines() if asked in line]


#
# What the cases change
#


def merge(r1, content):
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": content})


def add_unnumbered(r1, interface, **leaves):
    neighbor = {"interface": interface, "remote-as": "external", **leaves}
    merge(r1, {"interface-neighbor": [neighbor]})


def remove_unnumbered(r1, interface):
    edit_ok(r1, "delete", BGP + "/interface-neighbor[interface='%s']" % interface)


def add_numbered(r1, address, enhe=True, remote_as=65002):
    neighbor = {"address": address, "remote-as": remote_as}
    if enhe is not None:
        neighbor["capability"] = {"extended-next-hop": enhe}
    merge(r1, {"neighbor": [neighbor]})


def remove_numbered(r1, address):
    edit_ok(r1, "delete", BGP + "/neighbor[address='%s']" % address)


def add(r1, kind):
    "A neighbor of kind that needs r1-eth0."
    if kind == "unnumbered":
        add_unnumbered(r1, ETH0)
    else:
        add_numbered(r1, NUMBERED)


def remove(r1, kind):
    if kind == "unnumbered":
        remove_unnumbered(r1, ETH0)
    else:
        remove_numbered(r1, NUMBERED)


def setting(r1, value):
    "The instance's switch, None to unset it."
    if value is None:
        edit_ok(r1, "remove", BGP + "/" + SETTING)
    else:
        merge(r1, {SETTING: value})


def restart_mode(r1, value):
    "The graceful restart of the instance, None to unset it."
    if value is None:
        edit_ok(r1, "remove", BGP + "/graceful-restart/mode")
    else:
        merge(r1, {"graceful-restart": {"mode": value}})


def settle(r1):
    """Return when zebra has done all that bgpd asked so far: it does it in
    the order it is asked, and here is what bgpd asks after it."""
    add_unnumbered(r1, ETH2)
    expect(partial(starts_on, r1, ETH2))
    remove_unnumbered(r1, ETH2)
    expect(lambda: None if ETH2 not in advertised(r1) else "still on " + ETH2)


def restore(r1):
    "No neighbor, no setting, no route, and nothing advertised for bgpd."
    r1.run("ip -6 route del %s/128" % REMOTE)
    tree = datastore(r1, "running", BGP)["frr-bgp:bgp"]
    for neighbor in tree.get("neighbor", []):
        remove_numbered(r1, neighbor["address"])
    for neighbor in tree.get("interface-neighbor", []):
        remove_unnumbered(r1, neighbor["interface"])
    setting(r1, None)
    restart_mode(r1, None)
    for interface in (ETH0, ETH1, ETH2, OPERATOR):
        # the end of a neighbor that is alone on its interface ends them
        add_unnumbered(r1, interface)
        expect(partial(starts_on, r1, interface))
        remove_unnumbered(r1, interface)
    expect(partial(advertises_on, r1))


@pytest.fixture(name="r1")
def fixture_r1():
    """r1 without a neighbor and without advertisements for bgpd. A failed
    case does not skip the next one."""
    r1 = get_topogen().gears["r1"]
    down = r1.check_router_running()
    if down:
        pytest.skip(down)
    restore(r1)
    return r1


#
# Several neighbors on one interface
#


@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_only_neighbor(r1, kind):
    "The advertisements start with a neighbor that needs them and end with it."
    add(r1, kind)
    expect(partial(advertises_on, r1, ETH0))
    remove(r1, kind)
    expect(partial(advertises_on, r1))


def test_unnumbered_stays_when_numbered_goes(r1):
    add_unnumbered(r1, ETH0)
    add_numbered(r1, NUMBERED)
    expect(partial(resolved, r1, NUMBERED))
    expect(partial(advertises_on, r1, ETH0))
    settle(r1)
    remove_numbered(r1, NUMBERED)
    settle(r1)
    assert advertises_on(r1, ETH0) is None


def test_numbered_stays_when_unnumbered_goes(r1):
    add_unnumbered(r1, ETH0)
    add_numbered(r1, NUMBERED)
    expect(partial(resolved, r1, NUMBERED))
    expect(partial(advertises_on, r1, ETH0))
    settle(r1)
    remove_unnumbered(r1, ETH0)
    settle(r1)
    assert advertises_on(r1, ETH0) is None


def test_numbered_stays_when_numbered_goes(r1):
    add_numbered(r1, NUMBERED)
    add_numbered(r1, SECOND)
    for address in (NUMBERED, SECOND):
        expect(partial(resolved, r1, address))
    expect(partial(advertises_on, r1, ETH0))
    settle(r1)
    remove_numbered(r1, SECOND)
    settle(r1)
    assert advertises_on(r1, ETH0) is None
    remove_numbered(r1, NUMBERED)
    expect(partial(advertises_on, r1))


def test_instance_goes(r1):
    "The end of the instance is the end of its neighbors."
    add_unnumbered(r1, ETH0)
    add_numbered(r1, "2001:db8:2::2")
    expect(partial(advertises_on, r1, ETH0, ETH1))
    try:
        edit_ok(r1, "delete", BGP)
        expect(partial(advertises_on, r1))
    finally:
        merge(
            r1,
            {
                "autonomous-system": 65001,
                "router-id": "10.0.0.1",
                "ebgp-requires-policy": False,
            },
        )


#
# The way to a numbered neighbor
#


def test_route_to_neighbor_moves(r1):
    "Another interface leads to the neighbor: it is advertised on, and no other."
    r1.cmd_raises("ip -6 route add %s/128 dev %s" % (REMOTE, ETH0))
    add_numbered(r1, REMOTE, remote_as=65001)
    expect(partial(advertises_on, r1, ETH0))
    r1.cmd_raises("ip -6 route replace %s/128 dev %s" % (REMOTE, ETH1))
    expect(partial(starts_on, r1, ETH1))
    expect(partial(advertises_on, r1, ETH1), count=20)


def test_route_to_neighbor_goes_and_comes_back(r1):
    r1.cmd_raises("ip -6 route add %s/128 dev %s" % (REMOTE, ETH0))
    add_numbered(r1, REMOTE, remote_as=65001)
    expect(partial(advertises_on, r1, ETH0))
    r1.cmd_raises("ip -6 route del %s/128" % REMOTE)
    expect(partial(advertises_on, r1), count=20)
    r1.cmd_raises("ip -6 route add %s/128 dev %s" % (REMOTE, ETH0))
    expect(partial(advertises_on, r1, ETH0))


#
# The settings
#


@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_setting_off_before_neighbor(r1, kind):
    "Nothing starts for a neighbor that comes while the setting is off."
    setting(r1, False)
    add(r1, kind)
    # settle() waits for advertisements. zebra has what bgpd asked before the
    # registration of this neighbor's address.
    add_numbered(r1, PLAIN, enhe=None)
    expect(partial(tracked, r1, PLAIN))
    assert advertises_on(r1) is None


@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_setting_switched_off(r1, kind):
    "The advertisements end with the setting, under the neighbor."
    add(r1, kind)
    expect(partial(advertises_on, r1, ETH0))
    setting(r1, False)
    expect(partial(advertises_on, r1), count=20)


@pytest.mark.parametrize("value", [True, None])
@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_setting_switched_on(r1, kind, value):
    "True and unset start them for a neighbor that is there."
    setting(r1, False)
    add(r1, kind)
    if kind == "numbered":
        expect(partial(resolved, r1, NUMBERED))
    setting(r1, value)
    expect(partial(advertises_on, r1, ETH0), count=20)


def test_unnumbered_extended_next_hop_unset(r1):
    "An unnumbered neighbor needs them the same with the capability unset."
    add_unnumbered(r1, ETH0, capability={"extended-next-hop": True})
    expect(partial(advertises_on, r1, ETH0))
    neighbor = BGP + "/interface-neighbor[interface='%s']" % ETH0
    edit_ok(r1, "delete", neighbor + "/capability/extended-next-hop")
    settle(r1)
    assert advertises_on(r1, ETH0) is None


def test_numbered_follows_extended_next_hop(r1):
    "A numbered neighbor needs them with extended next hop only."
    add_numbered(r1, NUMBERED, enhe=None)
    expect(partial(resolved, r1, NUMBERED))
    settle(r1)
    assert advertises_on(r1) is None
    add_numbered(r1, NUMBERED, enhe=True)
    expect(partial(advertises_on, r1, ETH0))
    add_numbered(r1, NUMBERED, enhe=False)
    expect(partial(advertises_on, r1))


@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_operator_setting_stays(r1, kind):
    "The operator's own advertisements on an interface outlive bgpd's."
    assert advertises(r1, OPERATOR) and not advertises(r1, ETH0)
    if kind == "unnumbered":
        add_unnumbered(r1, OPERATOR)
    else:
        add_numbered(r1, "2001:db8:4::2")
    expect(partial(advertises_on, r1, OPERATOR))
    assert advertises(r1, OPERATOR)
    if kind == "unnumbered":
        remove_unnumbered(r1, OPERATOR)
    else:
        remove_numbered(r1, "2001:db8:4::2")
    expect(partial(advertises_on, r1))
    settle(r1)
    assert advertises(r1, OPERATOR) and not advertises(r1, ETH0)


#
# The connection to zebra
#


@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_neighbor_goes_without_connection(r1, kind):
    """A neighbor is removed while bgpd has no connection to zebra, and zebra
    stays: the next connection ends its advertisements. Those of a neighbor
    that stayed go on, and those of one that came start."""
    add(r1, kind)
    add_unnumbered(r1, ETH1)
    expect(partial(advertises_on, r1, ETH0, ETH1))
    relay("cut")
    try:
        remove(r1, kind)
        add_unnumbered(r1, ETH2)
    finally:
        relay("join")
    expect(partial(starts_on, r1, ETH2), count=90)
    expect(partial(advertises_on, r1, ETH1, ETH2), count=20)


def test_zebra_starts_again(r1):
    "A new zebra advertises for the neighbors that are there."
    add_unnumbered(r1, ETH0)
    add_numbered(r1, "2001:db8:2::2")
    expect(partial(advertises_on, r1, ETH0, ETH1))
    r1.net.killRouterDaemons(["zebra"])
    remove_unnumbered(r1, ETH0)
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", error
    expect(partial(advertises_on, r1, ETH1), count=90)


def first_configuration_sent(r1):
    "None when mgmtd told bgpd the end of its first configuration."
    out = json.loads(r1.vtysh_cmd("show mgmt backend-adapter all json"))
    states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
    return None if states.get("bgpd") == "sent" else "bgpd: %s" % states


@pytest.mark.parametrize("restarter", [True, False])
@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_neighbor_goes_without_bgpd(r1, kind, restarter):
    """bgpd alone starts again, without a load of the configuration file, and
    a neighbor was removed meanwhile: its advertisements end. With graceful
    restart zebra goes on while bgpd is away."""
    restart_mode(r1, "restarter" if restarter else None)
    add(r1, kind)
    add_unnumbered(r1, ETH1)
    expect(partial(advertises_on, r1, ETH0, ETH1))
    r1.net.killRouterDaemons(["bgpd"])
    try:
        remove(r1, kind)
        add_unnumbered(r1, ETH2)
        if restarter:
            assert advertises_on(r1, ETH0, ETH1) is None
    finally:
        error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
        assert error == "", error
    expect(partial(first_configuration_sent, r1))
    expect(partial(starts_on, r1, ETH2), count=90)
    # a new bgpd waits before it ends what it did not start
    expect(partial(advertises_on, r1, ETH1, ETH2), count=60)


@contextmanager
def restarted(r1):
    """bgpd alone is killed and starts again after the body, and zebra has what
    the new one asked for r1-eth2."""
    r1.net.killRouterDaemons(["bgpd"])
    try:
        yield
        add_unnumbered(r1, ETH2)
    finally:
        error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
        assert error == "", error
    expect(partial(first_configuration_sent, r1))
    expect(partial(starts_on, r1, ETH2), count=90)


@pytest.mark.parametrize("away", [False, True])
def test_interface_moves_to_a_vrf(r1, away):
    """The interface of an unnumbered neighbor moves to a VRF, where bgpd has no
    neighbor: its advertisements end there, also when that happens while bgpd is
    away in a graceful restart. Back in its VRF they start again."""
    if away:
        restart_mode(r1, "restarter")
    add_unnumbered(r1, ETH0)
    add_unnumbered(r1, ETH1)
    expect(partial(advertises_on, r1, ETH0, ETH1))
    r1.cmd_raises("ip link add red type vrf table 1001")
    r1.cmd_raises("ip link set red up")
    if away:
        r1.net.killRouterDaemons(["bgpd"])
    try:
        r1.cmd_raises("ip link set %s master red" % ETH0)
        if away:
            error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
            assert error == "", error
        expect(partial(advertises_on, r1, ETH1), count=90)
    finally:
        r1.cmd_raises("ip link set %s nomaster" % ETH0)
        r1.cmd_raises("ip link del red")
    expect(partial(advertises_on, r1, ETH0, ETH1), count=90)


@pytest.mark.parametrize("end", ["killed", "stopped"])
@pytest.mark.parametrize("restarter", [True, False])
def test_bgpd_stays_away(r1, end, restarter):
    """bgpd ends and none comes after it: nobody needs its advertisements. They end
    with it, with graceful restart when the time is over in which zebra waits for
    a new bgpd. Those of the operator go on."""
    needed = {ETH0, ETH1, OPERATOR}
    if restarter:
        merge(r1, {"graceful-restart": {"mode": "restarter", "rib-stale-time": STALE}})
    for interface in needed:
        add_unnumbered(r1, interface)
    expect(partial(advertises_on, r1, *needed))
    if end == "killed":
        r1.net.killRouterDaemons(["bgpd"])
    else:
        r1.net.stopRouterDaemons(["bgpd"])
    try:
        if restarter:
            stays(partial(advertises_on, r1, *needed), STALE // 2)
        topotest.expect_within(
            partial(advertises_on, r1),
            None,
            STALE if restarter else 5,
            "no advertisements for a bgpd that is gone",
        )
        for interface in (ETH0, ETH1):
            assert ended(r1, interface) is None
        assert goes_on(r1, OPERATOR) is None
    finally:
        error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
        assert error == "", error
        expect(partial(first_configuration_sent, r1))
        if restarter:
            edit_ok(r1, "remove", BGP + "/graceful-restart/rib-stale-time")
    # the new one asks again
    expect(partial(advertises_on, r1, *needed), count=90)


def test_needed_over_a_restart_of_bgpd(r1):
    """bgpd starts again with graceful restart, and zebra kept the
    advertisements a numbered neighbor needs. The new bgpd learns only from
    zebra's answer which interface that is: it asks for no stop there, not
    before the answer and not later."""
    # zebra logs each request for advertisements
    r1.vtysh_cmd("debug zebra events")
    restart_mode(r1, "restarter")
    add_numbered(r1, NUMBERED)
    expect(partial(resolved, r1, NUMBERED))
    expect(partial(advertises_on, r1, ETH0))
    since = len(zebra_log(r1))
    with restarted(r1):
        assert advertises_on(r1, ETH0) is None
    expect(partial(resolved, r1, NUMBERED))

    def kept():
        found = stops(r1, ETH0, since)
        return "\n".join(found) if found else advertises_on(r1, ETH0, ETH2)

    stays(kept, SETTLED + 10)
    # the log does tell a stop
    remove_numbered(r1, NUMBERED)
    expect(partial(advertises_on, r1, ETH2))
    assert stops(r1, ETH0, since)


#
# Beside a virtual router of vrrpd
#


def virtual_router_state(r1):
    routers = r1.vtysh_cmd("show vrrp json", isjson=True)
    states = {router["vrid"]: router["v6"]["status"] for router in routers}
    return states.get(VRID)


def is_master(r1):
    "None when the virtual router is master and advertised for."
    state = virtual_router_state(r1)
    if state != "Master":
        return "the virtual router is {}".format(state)
    return goes_on(r1, VIRTUAL)


def interface_config(r1, interface, *lines):
    text = "\n ".join(("interface " + interface,) + lines)
    config(r1, "configure terminal\n%s\n" % text)


def end_virtual_router(r1):
    interface_config(r1, VIRTUAL_LINK, "no vrrp %d" % VRID)


@pytest.fixture(name="virtual")
def fixture_virtual(r1):
    "r1 with an IPv6 virtual router that is master."
    r1.cmd_raises(
        "ip link add %s link %s address 00:00:5e:00:02:%02x type macvlan mode bridge"
        % (VIRTUAL, VIRTUAL_LINK, VRID)
    )
    r1.cmd_raises("ip -6 addr add %s/64 dev %s nodad" % (VIRTUAL_ADDRESS, VIRTUAL))
    r1.cmd_raises("ip link set %s up" % VIRTUAL)
    interface_config(
        r1,
        VIRTUAL_LINK,
        "vrrp %d version 3" % VRID,
        "vrrp %d ipv6 %s" % (VRID, VIRTUAL_ADDRESS),
    )
    try:
        expect(partial(is_master, r1))
        yield r1
    finally:
        if virtual_router_state(r1):
            end_virtual_router(r1)
        expect(lambda: "still there" if virtual_router_state(r1) else None)
        r1.run("ip link del " + VIRTUAL)


def needs_virtual(r1, kind):
    "A neighbor of kind needs the device of the virtual router."
    if kind == "unnumbered":
        add_unnumbered(r1, VIRTUAL)
    else:
        r1.cmd_raises("ip -6 route add %s/128 dev %s" % (REMOTE, VIRTUAL))
        add_numbered(r1, REMOTE, remote_as=65001)
        expect(partial(resolved, r1, REMOTE))
    expect(partial(starts_on, r1, VIRTUAL))


def leaves_virtual(r1, kind):
    if kind == "unnumbered":
        remove_unnumbered(r1, VIRTUAL)
    else:
        remove_numbered(r1, REMOTE)


def test_virtual_router_alone(virtual):
    "The advertisements of a virtual router last as long as it is master."
    settle(virtual)
    assert is_master(virtual) is None
    end_virtual_router(virtual)
    expect(partial(ended, virtual, VIRTUAL))


@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_virtual_router_stays_when_neighbor_goes(virtual, kind):
    needs_virtual(virtual, kind)
    leaves_virtual(virtual, kind)
    settle(virtual)
    assert is_master(virtual) is None
    end_virtual_router(virtual)
    expect(partial(ended, virtual, VIRTUAL))


def test_neighbor_stays_when_virtual_router_goes(virtual):
    """An unnumbered neighbor on the device needs them the same when the
    virtual router is gone, and vrrpd has turned the device off."""
    needs_virtual(virtual, "unnumbered")
    end_virtual_router(virtual)
    expect(lambda: "still there" if virtual_router_state(virtual) else None)
    settle(virtual)
    assert starts_on(virtual, VIRTUAL) is None
    assert goes_on(virtual, VIRTUAL) is None
    leaves_virtual(virtual, "unnumbered")
    expect(partial(ended, virtual, VIRTUAL))


@pytest.mark.parametrize("kind", ["unnumbered", "numbered"])
def test_virtual_router_stays_when_bgpd_ends(virtual, kind):
    """bgpd ends in order and with it what it asked for. The virtual router on
    the same device goes on advertising."""
    needs_virtual(virtual, kind)
    add_unnumbered(virtual, ETH1)
    expect(partial(starts_on, virtual, ETH1))
    bgpd = dict(virtual.net.listDaemons())["bgpd"]
    try:
        assert bgpd.signal(signal.SIGTERM), "bgpd ended before"
        assert bgpd.wait(30), "bgpd did not end within 30 s of SIGTERM"
        virtual.net.daemonsEndedByTest(["bgpd"])
        # what bgpd asked last has reached zebra
        expect(partial(ended, virtual, ETH1))
        stays(partial(is_master, virtual), 5)
    finally:
        error = virtual.net.startRouterDaemons(["bgpd"], replay_config=False)
        assert error == "", error
        expect(partial(starts_on, virtual, ETH1), count=90)


@pytest.mark.parametrize("restarter", [True, False])
def test_virtual_router_over_a_restart_of_bgpd(virtual, restarter):
    """bgpd is killed and starts again. A new bgpd ends what no neighbor needs
    on every interface: the virtual router goes on advertising."""
    restart_mode(virtual, "restarter" if restarter else None)
    with restarted(virtual):
        assert is_master(virtual) is None
    assert is_master(virtual) is None
    sent = interfaces(virtual)[VIRTUAL]["ndRouterAdvertisementsSent"]
    stays(partial(is_master, virtual), SETTLED + 10)
    assert interfaces(virtual)[VIRTUAL]["ndRouterAdvertisementsSent"] > sent


def test_operator_setting_ends_beside_virtual_router(virtual):
    """The operator's own setting and interval on the device end: the virtual
    router goes on advertising, not less often than it asked for."""

    def interval():
        return interfaces(virtual)[VIRTUAL].get("ndRouterAdvertisementsIntervalSecs")

    asked = interval()
    interface_config(
        virtual, VIRTUAL, "no ipv6 nd suppress-ra", "ipv6 nd ra-interval 77"
    )
    expect(lambda: None if interval() == 77 else interval())
    interface_config(virtual, VIRTUAL, "no ipv6 nd ra-interval", "ipv6 nd suppress-ra")
    expect(lambda: None if interval() != 77 else "still 77 s")
    settle(virtual)
    assert is_master(virtual) is None
    assert interval() <= asked


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
