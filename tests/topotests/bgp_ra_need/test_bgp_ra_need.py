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

r1 is alone: what a neighbor needs does not depend on its session. What bgpd
asked for is "bgpRAConfigured" of an interface in zebra. bgpd reaches zebra
through zapi_relay.py, which can lose the connection while both run on.

The settings, each with its states:
- router-advertisement-on-interface-neighbors unset, true and false, before
  the neighbor and changed under it, for both kinds of neighbor
- extended-next-hop of a numbered neighbor unset, true and false, of an
  unnumbered one unset and true (false is refused there)
- the operator's own advertisements on an interface off and on
"""

import json
import os
import subprocess
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import datastore, edit_ok, vrf_xpath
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

RELAY_SOCKET = "/var/run/frr/zapi-relay.sock"
RELAY = {}


def setup_module(mod):
    tgen = Topogen({"s%d" % number: ("r1",) for number in range(1, 5)}, mod.__name__)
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
        extra_daemons=[("bgpd", "--model -z " + RELAY_SOCKET)],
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
    entry = entries.get(address, {})
    if entry.get("valid") and entry.get("peer") == address:
        return None
    return "{}: {}".format(address, entry)


def advertises(r1, interface):
    "Whether zebra advertises on interface, for whomever."
    return "ndRouterAdvertisementsSent" in interfaces(r1)[interface]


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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
