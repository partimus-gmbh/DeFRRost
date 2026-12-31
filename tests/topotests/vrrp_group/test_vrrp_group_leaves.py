#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Each leaf of a group of /vrrp in each of its states: set, set to the other value, and
unset. One commit gives the groups of a plain interface, one in a VRF, an SVI, a VLAN
interface and a bond the same leaf, and the wire shows what each of them makes of it.
"""

import os
import socket
import statistics
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.keepalived import vrrp_mac
from lib.topogen import get_topogen

from gateway_watch import Advert, checksums
from vrrp_group_common import (
    LINKS,
    OWN,
    ROUTERS,
    device,
    macvlans,
    plain_ip,
    start,
)

# numbers is a fixture
from vrrp_group_config import (  # pylint: disable=W0611
    DUAL,
    PRIORITY,
    configure,
    everywhere,
    group,
    is_not_all,
    master_is,
    node_of,
    numbers,
    refused,
    state,
    states,
    target,
    until,
    waits,
    watch,
)

pytestmark = [pytest.mark.vrrpd]


def setup_module(mod):
    start(mod)


def teardown_module(mod):
    get_topogen().stop_topology()


def _counted(name, links, families, begin, more, what):
    now = states(node_of(name))
    for link in links:
        for family in families:
            key = (device(node_of(name), link), LINKS[link].number)
            was, is_ = (int(s[key][family]["counters"][what]) for s in (begin, now))
            if is_ < was + more:
                return "%s %s %s: %d %s, was %d" % (name, link, family, is_, what, was)
    return None


def heard(name, links=DUAL, families=("ipv4", "ipv6"), more=3):
    """What h1 hears while the router name sends more advertisements of each family on
    each link: {link: [advertisement]}."""
    host = node_of("h1")
    with watch(links) as seen:
        begin = states(node_of(name))
        what = "advertisements-sent"
        until(_counted, name, links, families, begin, more, what, limit=60)
    return {x: [a for a in seen.adverts if a.dev == device(host, x)] for x in links}


def only(adverts, six=False):
    "The advertisements of one address family. There are some."
    found = [a for a in adverts if (":" in a.src) == six]
    assert found, adverts
    return found


def sender(link, name):
    return "%s%d" % (LINKS[link].own4, OWN[name])


def test_unset():
    "A group with an address of each family alone: the defaults of the model."
    leaves = dict(priority=None, advertisement_interval=None)
    everywhere(**leaves)
    # equal priorities: the higher address of the sender wins, once both have sent
    until(_one_master, limit=30)
    for name in ROUTERS:
        for key, entry in states(node_of(name)).items():
            for family in ("ipv4", "ipv6"):
                got = entry[family]
                assert got["effective-priority"] == 100, (name, key, got)
                assert got["master-advertisement-interval"] == 100, (name, key, got)
                assert got["skew-time"] == 60, (name, key, got)
    master = _master_of("plain", "ipv4")
    for link, adverts in heard(master, links=("plain",), more=2).items():
        for six in (False, True):
            for a in only(adverts, six):
                assert (a.version, a.priority, a.interval) == (3, 100, 100), a
                assert a.number == LINKS[link].number, a
                assert a.mac == vrrp_mac(a.number, 6 if six else 4), a
        for a in only(adverts):
            assert a.checksum == checksums(a)[1], a


def _master_of(link, family):
    for name in ROUTERS:
        if state(node_of(name), link)[family]["state"] == "master":
            return name
    return None


def _one_master():
    for link in DUAL:
        for family in ("ipv4", "ipv6"):
            found = sorted(
                state(node_of(name), link).get(family, {}).get("state", "none")
                for name in ROUTERS
            )
            if found != ["backup", "master"]:
                return "%s %s: %s" % (link, family, found)
    return None


def test_priority():
    everywhere()
    master_is("r1")
    for link, adverts in heard("r1").items():
        for a in only(adverts) + only(adverts, True):
            assert a.priority == PRIORITY["r1"], (link, a)
    # raised above the master's, in the run
    everywhere(r2={"priority": 254})
    master_is("r2")
    for name, priority in (("r1", 200), ("r2", 254)):
        got = state(node_of(name), "plain")["ipv4"]
        assert got["effective-priority"] == priority, (name, got)
    # the lowest one there is
    everywhere(r2={"priority": 1})
    master_is("r1")
    everywhere(r1={"admin_state": "disable"}, r2={"priority": 1})
    until(is_not_all, node_of("r2"), DUAL, "master", "serving")
    for a in heard("r2", links=("plain",))["plain"]:
        assert a.priority == 1, a


def test_preempt():
    "false: the better one stays behind the master that is there."
    everywhere(r1={"admin_state": "disable"}, preempt=False)
    until(is_not_all, node_of("r2"), DUAL, "master", "serving")
    everywhere(preempt=False)
    until(is_not_all, node_of("r1"), DUAL, "backup", "held")
    # ten intervals of the master are three times what a backup waits for
    heard("r2", more=10)
    assert is_not_all(node_of("r1"), DUAL, "backup", "held") is None
    # true in the run: it takes over
    everywhere(preempt=True)
    master_is("r1")
    # unset is true
    everywhere(r1={"admin_state": "disable"})
    until(is_not_all, node_of("r2"), DUAL, "master", "serving")
    everywhere()
    master_is("r1")


def test_admin_state():
    "disable: the master says goodbye, and its device is held in front of that."
    everywhere(admin_state="enable")
    master_is("r1")
    with watch() as seen:
        everywhere(r1={"admin_state": "disable"})
        until(is_not_all, node_of("r2"), DUAL, "master", "serving")
    for link in DUAL:
        until(waits, node_of("r1"), link, "admin-state disable")
        goodbyes = [
            a
            for a in seen.adverts
            if a.dev == device(node_of("h1"), link) and not a.priority
        ]
        assert sorted(":" in a.src for a in goodbyes) == [False, True], (link, goodbyes)
        assert sender(link, "r1") in [a.src for a in goodbyes], (link, goodbyes)
    assert not any(d["up"] for d in macvlans(node_of("r1")).values())


def _interval_is(name, interval):
    for link in DUAL:
        for family in ("ipv4", "ipv6"):
            got = state(node_of(name), link)[family]
            if got["master-advertisement-interval"] != interval:
                return "%s %s %s: %s, expected %d" % (name, link, family, got, interval)
    return None


def test_interval():
    "The interval of the master is the one of its backup, changed in the run."
    everywhere()
    master_is("r1")
    for interval in (1, 25, 4095, 10):
        # the backup has another one of its own
        everywhere(r1={"advertisement_interval": interval})
        for name in ROUTERS:
            until(_interval_is, name, interval)
        assert is_not_all(node_of("r1"), DUAL, "master", "serving") is None
        assert is_not_all(node_of("r2"), DUAL, "backup", "held") is None
        if interval > 100:
            continue
        for link, adverts in heard("r1", more=20).items():
            for six in (False, True):
                times = [a.time for a in only(adverts, six)]
                step = statistics.median(b - a for a, b in zip(times, times[1:]))
                assert 0.005 * interval < step < 0.02 * interval, (link, interval, step)


def _versions(more=3):
    "{link: the versions of the IPv4 and of the IPv6 advertisements} of r1."
    return {
        link: tuple({a.version for a in only(adverts, six)} for six in (False, True))
        for link, adverts in heard("r1", more=more).items()
    }


@pytest.mark.parametrize("version,sent", [("2", 2), ("3", 3), (None, 3)])
def test_version(version, sent):
    "The version is that of IPv4, IPv6 speaks 3 beside it."
    everywhere(ipv4={"version": version}, advertisement_interval=100)
    master_is("r1")
    assert _versions() == {link: ({sent}, {3}) for link in DUAL}


def _slowly():
    """Version 2 with IPv4 alone, 1 s in the beginning and 255 s then. A node hears its own
    interval alone, so the backup is the first one to have it. What h1 heard."""
    leaves = dict(ipv4={"version": "2"}, ipv6=False)
    everywhere(advertisement_interval=100, **leaves)
    master_is("r1", families=("ipv4",))
    with watch() as seen:
        for name in reversed(ROUTERS):
            node = node_of(name)
            entry = dict(leaves, advertisement_interval=25500)
            configure(node, [group(node, link, **entry) for link in DUAL])
        # the timer of the second that runs ends once more, and what goes out then has the
        # new interval: r1 has done that when it sends no more every second
        until(_Quiet("r1").is_not, limit=10)
    return seen


class _Quiet:
    "Whether a router has sent nothing for longer than the interval of a second."

    def __init__(self, name):
        self.name, self.sent, self.since = name, None, None

    def is_not(self):
        now = states(node_of(self.name))
        sent = [
            now[key]["ipv4"]["counters"]["advertisements-sent"] for key in sorted(now)
        ]
        if sent != self.sent:
            self.sent, self.since = sent, time.monotonic()
        quiet = time.monotonic() - self.since
        return None if quiet > 1.5 else "sent %s, %.1f s ago" % (sent, quiet)


def test_version_2_slowly():
    "An interval that version 3 has no room for: 25500. The backup waits three of them."
    seen = _slowly()
    slow = {a.dev for a in seen.adverts if a.interval == 25500 and a.version == 2}
    assert slow == {device(node_of("h1"), link) for link in DUAL}
    # with the interval of before it would take over within 3.6 s
    end = time.monotonic() + 5
    while time.monotonic() < end:
        assert is_not_all(node_of("r2"), DUAL, "backup", "held", ("ipv4",)) is None


def test_version_2_interval_of_the_master():
    "The state of the backup has the interval that the master advertises."
    _slowly()
    for link in DUAL:
        got = state(node_of("r2"), link)["ipv4"]
        assert got["master-advertisement-interval"] == 25500, (link, got)


def test_versions_differ():
    "A node that speaks 2 does not hear one that speaks 3: both serve, and say so."
    leaves = dict(advertisement_interval=100, ipv6=False)
    everywhere(r1={"ipv4": {"version": "2"}}, r2={"ipv4": {"version": "3"}}, **leaves)
    for name in ROUTERS:
        until(is_not_all, node_of(name), DUAL, "master", "serving", ("ipv4",))


@pytest.mark.parametrize("value,pseudo", [(False, 0), (True, 1), (None, 1)])
def test_checksum(value, pseudo):
    everywhere(checksum_ipv4_pseudo_header=value)
    master_is("r1")
    for link, adverts in heard("r1").items():
        for a in only(adverts):
            assert a.checksum == checksums(a)[pseudo], (link, a)


def test_checksums_differ():
    "The leaf counts for what is received too: IPv4 has two masters, IPv6 has one."
    everywhere(r1={"checksum_ipv4_pseudo_header": False})
    for name in ROUTERS:
        until(is_not_all, node_of(name), DUAL, "master", "serving", ("ipv4",))
    master_is("r1", families=("ipv6",))
    everywhere()
    master_is("r1")


def device_with(node, link, mac):
    "The addresses on the device of the link with this MAC, None: there is none."
    for dev in macvlans(node).values():
        if (dev["parent"], dev["mac"]) == (device(node, link), mac):
            return dev["addresses"]
    return None


@pytest.mark.parametrize("family", ["ipv4", "ipv6", None])
def test_advertisement_family(family):
    "ipv6: one election for both families, each has its MAC."
    everywhere(ipv4={"advertisement-family": family})
    master_is("r1")
    for link, adverts in heard("r1").items():
        number = LINKS[link].number
        assert any(":" not in a.src for a in adverts) == (family != "ipv6"), link
        assert {a.mac for a in only(adverts, True)} == {vrrp_mac(number, 6)}, link
        four = device_with(node_of("r1"), link, vrrp_mac(number, 4))
        assert four == [LINKS[link].vip4], (link, four)


MAC4, MAC6 = "02:00:00:00:04:01", "02:00:00:00:06:01"
OVER6 = {"advertisement-family": "ipv6"}
# the leaves mac of both families and the MACs that they make
MACS = {
    "ipv4": ({"mac": MAC4}, None, MAC4, None),
    "ipv6": (None, {"mac": MAC6}, None, MAC6),
    "both": ({"mac": MAC4}, {"mac": MAC6}, MAC4, MAC6),
    "auto": ({"mac": "auto"}, {"mac": "auto"}, None, None),
    "one-device": (dict(OVER6, mac="ipv6"), None, "ipv6", None),
    "one-device-own": (dict(OVER6, mac="ipv6"), {"mac": MAC6}, MAC6, MAC6),
}


@pytest.mark.parametrize("case", MACS)
def test_mac(case):
    ipv4, ipv6, mac4, mac6 = MACS[case]
    everywhere(ipv4=ipv4, ipv6=ipv6)
    master_is("r1")
    want = {}
    for link in DUAL:
        number = LINKS[link].number
        six = mac6 or vrrp_mac(number, 6)
        want[link] = (six if mac4 == "ipv6" else mac4 or vrrp_mac(number, 4), six)
        got = state(node_of("r1"), link)
        assert (got["ipv4"]["virtual-mac"], got["ipv6"]["virtual-mac"]) == want[link]
    targets = [target(x, plain_ip(LINKS[x].vip4), want[x][0]) for x in DUAL]
    targets += [target(x, plain_ip(LINKS[x].vip6), want[x][1]) for x in DUAL]
    with watch(targets=targets, step=0.05) as seen:
        until(
            _counted,
            "r1",
            DUAL,
            ("ipv6",),
            states(node_of("r1")),
            5,
            "advertisements-sent",
        )
    for t in targets:
        assert seen.macs(t.vip) == [t.mac], t
        assert seen.doubles(t.vip) == [], t
    devs = {d["parent"]: 0 for d in macvlans(node_of("r1")).values()}
    for dev in macvlans(node_of("r1")).values():
        devs[dev["parent"]] += 1
    assert set(devs.values()) == {
        1 if want["plain"][0] == want["plain"][1] else 2
    }, devs


@pytest.mark.parametrize("four,six", [(None, None), (26, 80), (32, 128)])
def test_prefix_length(four, six):
    "Unset: the length of the interface's subnet."
    for name in ROUTERS:
        node = node_of(name)
        configure(node, [_with_lengths(node, link, four, six) for link in DUAL])
    master_is("r1")
    for link in DUAL:
        spec, node = LINKS[link], node_of("r1")
        got = device_with(node, link, vrrp_mac(spec.number, 4))
        assert got == ["%s/%d" % (plain_ip(spec.vip4), four or 24)], (link, got)
        got = device_with(node, link, vrrp_mac(spec.number, 6))
        assert "%s/%d" % (plain_ip(spec.vip6), six or 64) in got, (link, got)
        assert device_with(node_of("r2"), link, vrrp_mac(spec.number, 4)) == [], link


def _with_lengths(node, link, four, six):
    def address(ip, length):
        entry = {"ip": plain_ip(ip)}
        if length:
            entry["prefix-length"] = length
        return {"address": [entry]}

    spec = LINKS[link]
    return group(
        node, link, ipv4=address(spec.vip4, four), ipv6=address(spec.vip6, six)
    )


def test_prefix_length_without_a_subnet():
    "An address in no subnet of the interface has the length of a host."
    addresses = [{"ip": "192.0.2.1"}, {"ip": "192.0.2.129", "prefix-length": 25}]
    everywhere(ipv4={"address": addresses})
    master_is("r1")
    for link in DUAL:
        got = device_with(node_of("r1"), link, vrrp_mac(LINKS[link].number, 4))
        assert got == ["192.0.2.1/32", "192.0.2.129/25"], (link, got)


def test_addresses_change():
    "An address comes to a group that runs, and goes."
    everywhere()
    master_is("r1")
    for more in (True, False):
        for name in ROUTERS:
            node = node_of(name)
            configure(node, [_two_addresses(node, link, more) for link in DUAL])
        until(_addresses_are_not, more)
        master_is("r1")
        for link, adverts in heard("r1").items():
            want = 2 if more else 1
            assert len(only(adverts)[-1].addresses) == want, (link, adverts)
            assert len(only(adverts, True)[-1].addresses) == want + 1, (link, adverts)
            # the link-local address is the first one
            assert only(adverts, True)[-1].addresses[0].startswith("fe80:"), link


def _two_addresses(node, link, more):
    spec = LINKS[link]
    four = [{"ip": plain_ip(spec.vip4)}] + [{"ip": spec.own4 + "40"}] * more
    six = [{"ip": plain_ip(spec.vip6)}] + [{"ip": spec.own6 + "40"}] * more
    return group(node, link, ipv4={"address": four}, ipv6={"address": six})


def _addresses_are_not(more):
    for link in DUAL:
        spec = LINKS[link]
        four = device_with(node_of("r1"), link, vrrp_mac(spec.number, 4)) or []
        six = device_with(node_of("r1"), link, vrrp_mac(spec.number, 6)) or []
        if (len(four), len(six)) != ((2, 3) if more else (1, 2)):
            return "%s: %s %s" % (link, four, six)
    return None


def test_link_local_alone():
    "A group with IPv6's link-local address and nothing else, and one with IPv4 alone."
    everywhere(ipv4=False, ipv6={"address": None})
    master_is("r1", families=("ipv6",))
    for adverts in heard("r1", families=("ipv6",)).values():
        assert all(len(a.addresses) == 1 for a in adverts), adverts
    assert "state" not in state(node_of("r1"), "plain").get("ipv4", {})
    everywhere(ipv6=False)
    master_is("r1", families=("ipv4",))
    for adverts in heard("r1", families=("ipv4",)).values():
        assert not [a for a in adverts if ":" in a.src], adverts
    assert "state" not in state(node_of("r1"), "plain").get("ipv6", {})


@pytest.mark.parametrize("number", [1, 255])
def test_number(number):
    everywhere(group_id=number)
    until(_number_serves, number)
    for link, adverts in heard_number(number).items():
        assert {a.number for a in adverts} == {number}, link
        assert {a.mac for a in adverts} == {vrrp_mac(number, 4), vrrp_mac(number, 6)}


def _number_serves(number):
    for name, role in zip(ROUTERS, ("master", "backup")):
        for link in DUAL:
            for family in ("ipv4", "ipv6"):
                got = state(node_of(name), link, number).get(family, {})
                if got.get("state") != role:
                    return "%s %s %s: %s" % (name, link, family, got)
    return None


def heard_number(number):
    key = (device(node_of("r1"), "plain"), number)

    def sent():
        return int(
            states(node_of("r1"))[key]["ipv6"]["counters"]["advertisements-sent"]
        )

    with watch() as seen:
        begin = sent()
        until(lambda: None if sent() > begin + 5 else "too few advertisements")
    host = node_of("h1")
    return {x: [a for a in seen.adverts if a.dev == device(host, x)] for x in DUAL}


def test_end_of_the_subnet():
    "The network and the broadcast address of the interface's subnet: the group waits."
    for last in ("0", "255"):
        node = node_of("r1")
        entries = [
            group(node, x, ipv4={"address": [{"ip": LINKS[x].own4 + last}]})
            for x in DUAL
        ]
        configure(node, entries)
        for link in DUAL:
            until(waits, node, link, "no host can have it as its gateway", ("ipv4",))
        # IPv6 elects for itself
        until(is_not_all, node, DUAL, "master", "serving", ("ipv6",))


BAD4 = {"address": [{"ip": "10.0.2.0", "prefix-length": 24}]}
REFUSED = {
    "no-address": (dict(ipv4=False, ipv6=False), "at least one address"),
    "no-link-local": (dict(ipv6={"link-local": None}), "needs an IPv6 link-local"),
    "priority-0": (dict(priority=0), "priority"),
    "priority-255": (dict(priority=255), "priority"),
    "number-0": (dict(group_id=0), "group-id"),
    "interval-0": (dict(advertisement_interval=0), "advertisement-interval"),
    "interval-4096": (dict(advertisement_interval=4096), "at most 4095 centiseconds"),
    "version-2-part-of-a-second": (
        dict(ipv4={"version": "2"}, advertisement_interval=150),
        "carries the interval in seconds",
    ),
    "version-2-without-ipv4": (
        dict(ipv4={"address": None, "version": "2"}, advertisement_interval=100),
        "version 2 needs IPv4 addresses",
    ),
    "version-2-checksum": (
        dict(
            ipv4={"version": "2"},
            advertisement_interval=100,
            checksum_ipv4_pseudo_header=False,
        ),
        "only applies to VRRP version 3 for IPv4",
    ),
    "over-ipv6-checksum": (
        dict(ipv4=OVER6, checksum_ipv4_pseudo_header=False),
        "only applies to VRRP version 3 for IPv4",
    ),
    "over-ipv6-version-2": (
        dict(ipv4=dict(OVER6, version="2"), advertisement_interval=100),
        "advertisement-family ipv6 needs IPv4 addresses",
    ),
    "one-mac-two-elections": (dict(ipv4={"mac": "ipv6"}), "mac ipv6 needs"),
    "one-mac-given": (
        dict(ipv4={"mac": MAC4}, ipv6={"mac": MAC4}),
        "one MAC for both address families",
    ),
    "mac-without-ipv4": (
        dict(ipv4={"address": None, "mac": MAC4}),
        "mac needs IPv4 addresses",
    ),
    "mac-without-ipv6": (
        dict(ipv6={"address": None, "link-local": None, "mac": MAC6}),
        "ipv6 mac needs",
    ),
    "link-local": (dict(ipv6={"link-local": "2001:db8::1"}), "must be an fe80::"),
    "loopback": (dict(ipv4={"address": [{"ip": "127.0.0.1"}]}), "as its gateway"),
    "multicast": (dict(ipv4={"address": [{"ip": "224.0.0.1"}]}), "as its gateway"),
    "network-address": (dict(ipv4=BAD4), "no host can have it as its gateway"),
}


@pytest.mark.parametrize("case", REFUSED)
def test_refused(case):
    leaves, message = REFUSED[case]
    node = node_of("r1")
    refused(node, group(node, "plain", **leaves), message)


ADVERTISE = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 112)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(sys.argv[1]))
s.bind((sys.argv[1], 0))
s.sendto(bytes.fromhex(sys.argv[2]), ("224.0.0.18", 0))
"""


def test_master_answers_a_lower_priority():
    """A master that hears a lower priority advertises at once (RFC 9568 section 6.4.3): the
    other one goes then, and not an interval later."""
    link, interval = "plain", 1000
    everywhere((link,))
    master_is("r1", (link,))
    everywhere((link,), advertisement_interval=interval, ipv6=False)
    for name in ROUTERS:
        until(_interval_on, name, link, interval)
    host, spec = node_of("h1"), LINKS[link]
    source = sender(link, "h1")
    body = bytes([0x31, spec.number, 1, 1]) + interval.to_bytes(2, "big") + b"\0\0"
    body += socket.inet_aton(plain_ip(spec.vip4))
    own = Advert(0, "", "", source, 3, spec.number, 1, interval, [], 0, body)
    body = body[:6] + checksums(own)[1].to_bytes(2, "big") + body[8:]
    with watch((link,)) as seen:
        # behind one of r1's own, so that the next one of these is an interval away
        begin = states(node_of("r1"))
        until(_counted, "r1", (link,), ("ipv4",), begin, 1, "advertisements-sent")
        at = time.monotonic()
        host.cmd_raises(["python3", "-I", "-c", ADVERTISE, source, body.hex()])
        begin = states(node_of("r1"))
        until(_counted, "r1", (link,), ("ipv4",), begin, 1, "advertisements-sent")
    times = [a.time - at for a in seen.adverts if a.src == sender(link, "r1")]
    after = [t for t in times if t > 0]
    assert after and after[0] < 1, times


def _interval_on(name, link, interval):
    got = state(node_of(name), link)["ipv4"]
    return None if got["master-advertisement-interval"] == interval else got


def test_nothing_is_left():
    for name in ROUTERS:
        configure(node_of(name), [])
    for name in ROUTERS:
        until(lambda n=name: macvlans(node_of(n)) or None)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
