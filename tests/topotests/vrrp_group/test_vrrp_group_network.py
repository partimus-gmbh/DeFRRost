#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The network of these suites carries a virtual router on each of its links, before one
of FRR runs on it: keepalived on both routers, the host finds the address behind the
virtual MAC, also when the master has stopped. Then nothing of keepalived is left.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.keepalived import Instance, Keepalived, vrrp_mac
from lib.topogen import get_topogen

from vrrp_group_common import (
    LINKS,
    OWN,
    ROUTERS,
    device,
    expect,
    is_not_behind,
    macvlans,
    plain_ip,
    start,
    station,
)

pytestmark = [pytest.mark.vrrpd]

HIGH, LOW = 200, 100
CASES = [
    (link, fam) for link in LINKS for fam in (4, 6) if fam == 4 or LINKS[link].vip6
]


def setup_module(mod):
    start(mod)


def teardown_module(mod):
    get_topogen().stop_topology()


def instance(node, link, fam, priority):
    spec = LINKS[link]
    params = dict(
        name="vi",
        interface=device(node, link),
        vrid=spec.number,
        priority=priority,
        use_vmac="vm",
        vrf=spec.vrf,
    )
    if not spec.own4:
        # the IPv4 address follows an election over IPv6
        params.update(
            native_ipv6=True,
            no_virtual_ipaddress=True,
            excluded=["%s use_vmac" % spec.vip4],
        )
    elif fam == 4:
        params.update(vips=[spec.vip4])
    else:
        params.update(vips=["fe80::%d/64" % spec.number, spec.vip6])
    return Instance(**params)


@pytest.mark.parametrize("link,fam", CASES, ids=["%s-ipv%d" % c for c in CASES])
def test_election(link, fam):
    tgen = get_topogen()
    host, spec = tgen.gears["h1"], LINKS[link]
    address = plain_ip(spec.vip4 if fam == 4 else spec.vip6)
    mac = vrrp_mac(spec.number, fam)
    speakers = [Keepalived(tgen.gears[name]) for name in ROUTERS]
    try:
        for speaker, name, priority in zip(speakers, ROUTERS, (HIGH, LOW)):
            speaker.start([instance(tgen.gears[name], link, fam, priority)])
        speakers[0].wait_state("vi", "MASTER")
        speakers[1].wait_state("vi", "BACKUP")
        expect(is_not_behind, host, link, address, mac)
        speakers[0].stop()
        speakers[1].wait_state("vi", "MASTER")
        expect(is_not_behind, host, link, address, mac)
    finally:
        for speaker in speakers:
            speaker.stop()
    for name in ROUTERS:
        assert macvlans(tgen.gears[name]) == {}, name
    expect(is_not_behind, host, link, address, None)


@pytest.mark.parametrize("link", LINKS)
def test_own_addresses(link):
    "The host reaches the own addresses of both routers."
    host, spec = get_topogen().gears["h1"], LINKS[link]
    for name in ROUTERS:
        for own in filter(None, (spec.own4, spec.own6)):
            address = "%s%d" % (own, OWN[name])
            expect(_not_reached, host, link, address)


def _not_reached(host, link, address):
    if station(host, link, address):
        return None
    return "h1 does not reach %s on %s" % (address, link)


def test_no_group():
    "FRR has no virtual router, and has made no device."
    for name in ROUTERS:
        node = get_topogen().gears[name]
        assert node.vtysh_cmd("show vrrp json", isjson=True) == [], name
        assert macvlans(node) == {}, name


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
