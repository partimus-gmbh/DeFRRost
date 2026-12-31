#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Daemons of the router that serves groups of /vrrp end, by a signal that they can answer and
by one that they cannot, and start again: what a host loses, that no address has two
holders, and that nothing of the groups is left once they are gone.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../vrrp_group"))

# pylint: disable=C0413
from lib.keepalived import vrrp_mac
from lib.topogen import get_topogen

from gateway_watch import SenderWatch
from vrrp_group_common import LINKS, ROUTERS, device, macvlans, plain_ip, start

# numbers is a fixture
from vrrp_group_config import (  # pylint: disable=W0611
    HANDOVER,
    configure,
    everywhere,
    is_not_all,
    master_is,
    measured,
    node_of,
    numbers,
    one_holder,
    state,
    target,
    until,
    watch,
)

pytestmark = [pytest.mark.vrrpd]

# an interface without a bridge, and one with the bridge's own entries
KINDS = ("plain", "vlan200")


def setup_module(mod):
    start(mod)


def teardown_module(mod):
    get_topogen().stop_topology()


def targets():
    "The questions of the host: those of the plain interface are the first ones."
    out = []
    for link in KINDS:
        spec = LINKS[link]
        out.append(target(link, plain_ip(spec.vip4), vrrp_mac(spec.number, 4)))
        out.append(target(link, plain_ip(spec.vip6), vrrp_mac(spec.number, 6)))
    return out


def all_daemons(node):
    return [name for name, _ in node.net.listDaemons()]


def end(node, daemons, how):
    if how == "kill":
        node.net.killRouterDaemons(daemons, wait=True)
    else:
        node.stopDaemons(daemons)


def filters(node, link):
    out = node.cmd("tc -j filter show dev %s ingress" % device(node, link)).strip()
    return [f for f in json.loads(out or "[]") if "options" in f]


def entries(node):
    out = json.loads(node.cmd_raises("bridge -j fdb show br br0") or "[]")
    macs = {vrrp_mac(LINKS["vlan200"].number, fam) for fam in (4, 6)}
    return [e for e in out if e.get("mac") in macs and e.get("ifname") == "br0"]


def left(node):
    "What there is of the groups in the kernel."
    found = [macvlans(node), entries(node)] + [filters(node, link) for link in KINDS]
    return found if any(found) else None


CASES = [
    (what, how)
    for what in ("zebra", "vrrpd", "zebra+vrrpd", "all")
    for how in ("stop", "kill")
]
# nobody is left to close the devices until the next zebra does
NOBODY = (("zebra+vrrpd", "kill"), ("all", "kill"))


def r1_ends(what, how):
    """The daemons of r1 end while it is the master with the default interval, r2 takes
    over, and they start again. Returns (the watch of the host, that of the senders on the
    plain interface, when r1 had its daemons again). Without a takeover within the time of
    three of them, r1 has served all the time."""
    r1, r2 = node_of("r1"), node_of("r2")
    everywhere(KINDS, advertisement_interval=None)
    master_is("r1", KINDS)
    r1.vtysh_cmd("write memory")
    daemons = all_daemons(r1) if what == "all" else what.split("+")
    macs = [t.mac for t in targets()]
    plain = {node: device(node, "plain") for node in (r1, r2)}
    with SenderWatch(plain, macs) as own, watch(KINDS, targets()) as seen:
        end(r1, daemons, how)
        if (what, how) == ("zebra", "kill"):
            # vrrpd goes on, and what is in the kernel too
            until(_heard_more, seen_by_r2(), 11)
            assert is_not_all(r2, KINDS, "backup", "held") is None
        else:
            until(is_not_all, r2, KINDS, "master", "serving")
        error = r1.net.startRouterDaemons(daemons)
        assert not error, error
        back = time.monotonic()
        master_is("r1", KINDS, limit=60)
    return seen, own, back


def seen_by_r2():
    "The advertisements that r2 has received on the plain interface."
    counters = state(node_of("r2"), "plain")["ipv4"]["counters"]
    return int(counters["advertisements-received"])


def _heard_more(begin, more):
    now = seen_by_r2()
    return None if now >= begin + more else "%d since %d" % (now, begin)


@pytest.mark.parametrize("what,how", CASES, ids=["%s-%s" % c for c in CASES])
def test_restart(what, how):
    r1 = node_of("r1")
    seen, own, back = r1_ends(what, how)
    name = "%s %s" % (what, how)
    devices = sorted((d["parent"], d["mac"]) for d in macvlans(r1).values())
    wanted = sorted(
        (device(r1, link), vrrp_mac(LINKS[link].number, fam))
        for link in KINDS
        for fam in (4, 6)
    )
    assert devices == wanted, name
    if (what, how) in NOBODY:
        for t in targets():
            lost, times = seen.lost_ms(t.vip), seen.together(t.vip)
            both = seen.together_ms(t.vip)
            measured("%s: %s %d ms, two holders %d ms", name, t.vip, lost, both)
            # the next zebra closes what it finds, long before it serves again
            for begin, stop in times:
                assert stop < back + 1 or stop - begin <= HANDOVER / 1000, (
                    name,
                    t,
                    times,
                )
            assert seen.macs(t.vip) == [t.mac], (name, t)
        return
    one_holder(seen, name)
    for t in targets():
        # three intervals and the skew time are 3.6 s
        assert seen.lost_ms(t.vip) < 4500, (name, t)
    for mac in [t.mac for t in targets()][:2]:
        assert own.senders(mac) == ["r1", "r2", "r1"], (name, mac)


@pytest.mark.parametrize("what", ["zebra", "vrrpd", "zebra+vrrpd", "all"])
def test_goodbye(what):
    "An orderly stop: the master closes its devices and says that it goes, r2 waits no longer."
    seen, _, _ = r1_ends(what, "stop")
    host = node_of("h1")
    for link in KINDS:
        goodbyes = [
            a for a in seen.adverts if a.dev == device(host, link) and not a.priority
        ]
        assert sorted(":" in a.src for a in goodbyes) == [False, True], (link, goodbyes)
    for t in targets():
        assert seen.lost_ms(t.vip) < 1500, t


def test_groups_go_while_zebra_is_away():
    "The next zebra finds what the last one made, and that nobody wants it any more."
    r1 = node_of("r1")
    for how in ("stop", "kill"):
        everywhere(KINDS)
        master_is("r1", KINDS)
        end(r1, ["zebra"], how)
        configure(r1, [])
        error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        assert not error, error
        until(left, r1, limit=60)
        until(is_not_all, node_of("r2"), KINDS, "master", "serving")


def _made_for_ipv4(node):
    "FRR's device of the group on the plain interface."
    parent, mac = device(node, "plain"), vrrp_mac(LINKS["plain"].number, 4)
    found = [
        name
        for name, dev in macvlans(node).items()
        if (dev["parent"], dev["mac"]) == (parent, mac)
    ]
    assert len(found) == 1, found
    return found[0]


def _link(node, dev):
    return json.loads(node.cmd_raises("ip -j -d link show dev %s" % dev))[0]


def _left_alone(node, devices):
    "Those are there, without an address of the group and without a hold, and nothing else."
    found = json.loads(node.cmd_raises("ip -j -d addr show type macvlan") or "[]")
    found = [dev for dev in found if dev]
    if {dev["ifname"]: dev["ifindex"] for dev in found} != devices:
        return found
    if any(dev["addr_info"] or dev.get("proto_down") for dev in found):
        return found
    return [f for link in KINDS for f in filters(node, link)] or None


def _start_zebra(node):
    error = node.net.startRouterDaemons(["zebra"])
    assert not error, error


@pytest.mark.parametrize("named", ["mine4", "frr-v900", None])
def test_somebodys_device_while_zebra_is_away(named):
    """zebra is killed, and somebody deletes its device and makes one with the virtual MAC,
    with a name of their own, one like those of FRR, or the very name. The group serves with
    it, and leaves it there."""
    r1 = node_of("r1")
    everywhere(KINDS)
    master_is("r1", KINDS)
    r1.vtysh_cmd("write memory")
    before = _made_for_ipv4(r1)
    dev, mac = named or before, vrrp_mac(LINKS["plain"].number, 4)
    end(r1, ["zebra"], "kill")
    r1.cmd_raises("ip link del %s" % before)
    r1.cmd_raises(
        "ip link add link %s name %s address %s type macvlan mode bridge"
        % (device(r1, "plain"), dev, mac)
    )
    r1.cmd_raises("ip link set %s addrgenmode none" % dev)
    r1.cmd_raises("ip link set %s up" % dev)
    ifindex = _link(r1, dev)["ifindex"]
    _start_zebra(r1)
    master_is("r1", KINDS, limit=60)
    assert state(r1, "plain")["ipv4"]["device"]["name"] == dev
    assert _link(r1, dev)["ifindex"] == ifindex
    configure(r1, [])
    until(_left_alone, r1, {dev: ifindex})
    r1.cmd_raises("ip link del %s" % dev)


def test_file_is_lost():
    "The devices of the zebra before are the operator's: the groups use them and leave them."
    r1 = node_of("r1")
    everywhere(KINDS)
    master_is("r1", KINDS)
    r1.vtysh_cmd("write memory")
    devices = {name: _link(r1, name)["ifindex"] for name in macvlans(r1)}
    assert len(devices) == 4, devices
    end(r1, ["zebra"], "kill")
    r1.cmd_raises("rm -r /var/run/frr/zebra-virtual-routers")
    _start_zebra(r1)
    master_is("r1", KINDS, limit=60)
    configure(r1, [])
    until(_left_alone, r1, devices)
    for name in devices:
        r1.cmd_raises("ip link del %s" % name)


def test_nothing_is_left():
    for name in ROUTERS:
        configure(node_of(name), [])
    for name in ROUTERS:
        until(left, node_of(name))


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
