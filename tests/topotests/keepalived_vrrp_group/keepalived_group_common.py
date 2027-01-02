# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
keepalived on r2 beside a group of /vrrp on r1: the network, the two configurations of each
case, and what both have to be. On a plain interface, one in a VRF and an SVI at once.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../vrrp_group"))

# pylint: disable=C0413
from lib.keepalived import Instance, Keepalived, vrrp_mac
from lib.topogen import get_topogen

from vrrp_group_common import LINKS, OWN, device, macvlans, plain_ip, start
from vrrp_group_config import (
    configure,
    group,
    is_not_all,
    node_of,
    state,
    target,
    until,
    watch,
)

KINDS = ("plain", "blue", "vlan200")
FRR, LOWER, HIGHER = 150, 100, 200
OVER6 = {"advertisement-family": "ipv6"}

# version and families of FRR's group, keepalived's version, the shortest interval that
# both have, in 1/100 s
CASES = {
    "v2-ipv4": (dict(ipv4={"version": "2"}, ipv6=False), 2, 100),
    "v3-ipv4": (dict(ipv6=False), 3, 1),
    "v3-ipv6": (dict(ipv4=False), 3, 1),
    "ipv4-over-ipv6": (dict(ipv4=OVER6, ipv6=False), 3, 1),
}


class Speaker:
    "keepalived on r2, one that the tests share: it is stopped at the end."

    one = None


def begin(mod):
    start(mod)
    Speaker.one = Keepalived(node_of("r2"))


def end():
    if Speaker.one is not None:
        Speaker.one.stop()
    get_topogen().stop_topology()


def nobody_is_left():
    "No virtual router runs, and what the two programs made is gone with them."
    Speaker.one.stop()
    configure(node_of("r1"), [])
    until(lambda: macvlans(node_of("r1")) or None)
    until(lambda: macvlans(node_of("r2")) or None)


def instance(link, case, priority, interval, preempt=True):
    spec, version = LINKS[link], CASES[case][1]
    more = {}
    if case == "ipv4-over-ipv6":
        more.update(native_ipv6=True, no_virtual_ipaddress=True)
        more.update(excluded=["%s use_vmac" % spec.vip4])
    elif case == "v3-ipv6":
        more.update(vips=["fe80::%d/64" % spec.number, spec.vip6])
    else:
        more.update(vips=[spec.vip4])
    return Instance(
        name=link,
        interface=device(node_of("r2"), link),
        vrid=spec.number,
        priority=priority,
        version=version,
        advert_int=interval / 100,
        use_vmac="ka%d" % LINKS[link].eth,
        vrf=spec.vrf,
        preempt=preempt,
        **more
    )


def frr(case, interval, priority=FRR, **leaves):
    r1 = node_of("r1")
    leaves = dict(CASES[case][0], advertisement_interval=interval, **leaves)
    configure(r1, [group(r1, x, priority=priority, **leaves) for x in KINDS])


def keepalived(case, interval, priority, **more):
    Speaker.one.start([instance(x, case, priority, interval, **more) for x in KINDS])


def families(case):
    "Where the state has the election: the family that has addresses."
    return ("ipv6",) if case == "v3-ipv6" else ("ipv4",)


def targets(case):
    found = []
    for link in KINDS:
        spec = LINKS[link]
        six = case == "v3-ipv6"
        vip = plain_ip(spec.vip6 if six else spec.vip4)
        found.append(target(link, vip, vrrp_mac(spec.number, 6 if six else 4)))
    return found


def roles(case, frr_role, keepalived_role):
    "FRR's groups and keepalived's instances have these roles on each link."
    dev = {"master": "serving", "backup": "held"}[frr_role]
    until(is_not_all, node_of("r1"), KINDS, frr_role, dev, families(case))
    for link in KINDS:
        Speaker.one.wait_state(link, keepalived_role)


def one_speaks(case, name, count=5):
    """At rest the router name advertises on each link, and nobody else does. Its
    advertisements are returned."""
    with watch(KINDS) as seen:
        host = node_of("h1")

        def enough():
            # the watch has them behind its end alone: FRR counts what passes on both sides
            for link in KINDS:
                now = _passed(link, case)
                if now < begin[link] + count:
                    return "%s: %d since %d" % (link, now, begin[link])
            return None

        begin = {link: _passed(link, case) for link in KINDS}
        until(enough, limit=count * 2 + 10)
    found = {}
    for link in KINDS:
        spec = LINKS[link]
        adverts = [a for a in seen.adverts if a.dev == device(host, link)]
        assert len(adverts) >= count, (link, adverts)
        if ":" not in adverts[0].src:
            assert {a.src for a in adverts} == {"%s%d" % (spec.own4, OWN[name])}, link
        assert len({a.src for a in adverts}) == 1, (link, {a.src for a in adverts})
        assert {a.version for a in adverts} == {CASES[case][1]}, link
        found[link] = adverts
    return found


def _passed(link, case):
    got = state(node_of("r1"), link)
    counters = got.get(families(case)[0], {}).get("counters", {})
    return sum(
        int(counters.get("advertisements-" + what, 0)) for what in ("sent", "received")
    )
