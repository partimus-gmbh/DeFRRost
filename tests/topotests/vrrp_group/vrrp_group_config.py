# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Groups of /vrrp for the network of vrrp_group_common.py: the configuration, the state that
mgmtd puts together, and the waits.
"""

import copy
import functools

import pytest

from lib.mgmt_edit import edit_ok, edit_refused
from lib.topogen import get_topogen
from lib.topolog import logger
from lib.topotest import expect_within

from gateway_watch import GatewayWatch, Target
from vrrp_group_common import LINKS, OWN, ROUTERS, device, plain_ip

ROOT = "/frr-vrrp:vrrp"
PRIORITY = {"r1": 200, "r2": 100}
FAMILIES = ("ipv4", "ipv6")
# A better router that comes back opens its device and then sends its first advertisement,
# the one that serves closes its own when it hears that: until then both answer, in ms
HANDOVER = 50
# the links where both families have an address of the interface
DUAL = tuple(link for link in LINKS if LINKS[link].own4)
FAST = 10


class Numbers:
    "Where the numbers of the case that runs go."

    put = None


@pytest.fixture(autouse=True)
def numbers(record_property):
    "A module that imports this has what measured() is told in the junit file."
    Numbers.put = record_property
    yield
    Numbers.put = None


def measured(what, *values):
    text = what % values
    logger.info("measured: %s", text)
    if Numbers.put:
        Numbers.put("measured", text)


def node_of(name):
    return get_topogen().gears[name]


def until(fn, *args, limit=30, wait=0.2):
    "Until fn returns None: it returns what is still wrong. limit in seconds."
    expect_within(functools.partial(fn, *args), None, limit, fn.__name__, wait)


def group(node, link, ipv4=None, ipv6=None, **leaves):
    """The entry of the link's group at node: the virtual addresses of the link, the
    priority of the node and ten advertisements in a second. A leaf that is None is left
    out, ipv4 and ipv6 are merged into the family's container, False takes it out."""
    spec = LINKS[link]
    four = {"address": [{"ip": plain_ip(spec.vip4)}]}
    six = {
        "link-local": "fe80::%d" % spec.number,
        "address": [{"ip": plain_ip(spec.vip6)}] if spec.vip6 else [],
    }
    entry = {
        "interface": device(node, link),
        "group-id": spec.number,
        "priority": PRIORITY[node.name],
        "advertisement-interval": FAST,
    }
    for name, base, change in (("ipv4", four, ipv4), ("ipv6", six, ipv6)):
        if change is not False:
            base.update(change or {})
            entry[name] = {k: v for k, v in base.items() if v is not None}
    entry.update({name.replace("_", "-"): value for name, value in leaves.items()})
    return {name: value for name, value in entry.items() if value is not None}


def tree(groups):
    return {"frr-vrrp:vrrp": {"group": copy.deepcopy(groups)}}


def configure(node, groups):
    "These groups and no others, in one commit."
    edit_ok(node, "replace", ROOT, tree(groups))


def refused(node, entry, message):
    edit_refused(node, "replace", ROOT, tree([entry]), message, ROOT)


def everywhere(links=DUAL, r1=None, r2=None, **leaves):
    """The group of each of links on both routers, with leaves on both and what r1 and r2
    have for one of them."""
    for name, own in zip(ROUTERS, (r1, r2)):
        node = node_of(name)
        configure(node, [group(node, x, **dict(leaves, **(own or {}))) for x in links])


def states(node):
    "{(interface, number): entry of the state}."
    out = node.vtysh_cmd("show mgmt get-data %s json" % ROOT, isjson=True)
    found = out.get("frr-vrrp:vrrp", {}).get("group", [])
    return {(e["interface"], e["group-id"]): e for e in found}


def state(node, link, number=None):
    return states(node).get((device(node, link), number or LINKS[link].number), {})


def is_not_all(node, links, role, dev, families=FAMILIES):
    "Each of links has the role and the state of its device in each family."
    now = states(node)
    for link in links:
        entry = now.get((device(node, link), LINKS[link].number), {})
        for family in families:
            got = entry.get(family, {})
            if (got.get("state"), got.get("device", {}).get("state")) != (role, dev):
                return "%s %s %s: %s, expected %s, %s" % (
                    node.name,
                    link,
                    family,
                    got,
                    role,
                    dev,
                )
    return None


def master_is(name, links=DUAL, families=FAMILIES, limit=30):
    "name serves on each link and the other router is behind it, held."
    other = ROUTERS[1 - ROUTERS.index(name)]
    until(is_not_all, node_of(name), links, "master", "serving", families, limit=limit)
    until(is_not_all, node_of(other), links, "backup", "held", families, limit=limit)


def waits(node, link, text, families=FAMILIES, number=None):
    "The group is in initialize, its device waits and the state says why."
    entry = state(node, link, number)
    for family in families:
        got = entry.get(family, {})
        if got.get("state") != "initialize" or text not in got.get("state-detail", ""):
            return "%s %s %s: %s, expected %r" % (node.name, link, family, got, text)
    return None


def target(link, vip, mac):
    "The host's question for vip on the link: gateway_watch.py."
    host, spec = node_of("h1"), LINKS[link]
    if ":" in vip:
        net = spec.own6 or "2001:db8:ffff::"
        own, ask = "%s%d" % (net, OWN["h1"]), "%s99" % net
    else:
        net = spec.own4 or spec.vip4.rsplit(".", 1)[0] + "."
        own, ask = "%s%d" % (net, OWN["h1"]), "%s99" % net
    return Target(device(host, link), vip, mac, own, ask)


def watch(links=DUAL, targets=(), **kwargs):
    host = node_of("h1")
    return GatewayWatch(host, [device(host, link) for link in links], targets, **kwargs)


def one_holder(seen, what, limit=HANDOVER):
    """The addresses that the host asked for had one holder but for the moment of a handover,
    and each answer had the virtual MAC. Logs what the host lost."""
    for t in seen.targets:
        lost, both = seen.lost_ms(t.vip), seen.together_ms(t.vip)
        measured("%s: %s %d ms, two holders %d ms", what, t.vip, lost, both)
    for t in seen.targets:
        both = seen.together_ms(t.vip)
        assert both <= limit, (what, t.vip, both, seen.doubles(t.vip)[:3])
        assert seen.macs(t.vip) == [t.mac], (
            what,
            t.vip,
            seen.macs(t.vip),
            seen.strange(t),
        )
