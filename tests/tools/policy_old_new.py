# SPDX-License-Identifier: GPL-2.0-or-later
#
# Route-maps with their lists and the policies that the converter makes of
# them, for the programs that run routes through both of them
# (tests/lib/policy_old_new.h).
#
#   policy_old_new.py          every clause, at each place that takes it. This is
#                              tests/lib/test_policy_old_new.tbl
#   policy_old_new.py pairs    two clauses in one entry and in two, at some places,
#                              pairs 0/8 gives the first of eight parts
#   policy_old_new.py pairs-others
#                              the same at the places of the other daemons
#   policy_old_new.py evpn     two and three fields of an EVPN route in one entry
#   policy_old_new.py FILE...  the route-maps of files, at the places they have
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import copy
import itertools
import json
import os
import re
import sys

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(SRCDIR, "tools", "bgp-convert"))

import classic  # noqa: E402
import conffile  # noqa: E402
import oldformat  # noqa: E402
import policy  # noqa: E402
import policyplaces  # noqa: E402
import topolicy  # noqa: E402

LIB = "frr-route-map:"
BGP = "frr-bgp-route-map:"
ZEBRA = "frr-zebra-route-map:"
OSPF = "frr-ospf-route-map:"
OSPF6 = "frr-ospf6-route-map:"
PIM = "frr-pim-route-map:"
VRF = "frr-vrf:vrf"
OLD = (policy.RMAP, policy.FILTER, policy.BGP_POLICY)
AS = 65001


def _numbers(text, names):
    return {n: int(t) for n, t in zip(names, text.split(":"))}


def _community(text):
    return _numbers(text, ("global-admin", "local-admin"))


def _large(text):
    return _numbers(text, ("global-admin", "local-data-1", "local-data-2"))


def _bgp_list(kind, *entries):
    "entries: (action, value...), or (action, {leaf: value})."
    out = []
    for at, (action, *values) in enumerate(entries, 1):
        entry = {"sequence": at * 5, "action": action}
        for value in values:
            entry.update(value)
        out.append(entry)
    name = "expanded" if any("regex" in e for e in out) else "standard"
    return ("frr-bgp-policy:bgp-policy", kind, {"type": name, "entry": out})


def _prefixes(family, *entries):
    out = []
    for at, (action, prefix, low, high) in enumerate(entries, 1):
        entry = {"sequence": at * 5, "action": action, family + "-prefix": prefix}
        if low:
            entry[family + "-prefix-length-greater-or-equal"] = low
        if high:
            entry[family + "-prefix-length-lesser-or-equal"] = high
        out.append(entry)
    return (policy.FILTER, "prefix-list", {"type": family, "entry": out})


def _access(family, *entries):
    leaf = "mac" if family == "mac" else family + "-prefix"
    out = [
        {"sequence": at * 5, "action": "permit", leaf: value}
        for at, value in enumerate(entries, 1)
    ]
    return (policy.FILTER, "access-list", {"type": family, "entry": out})


def _values(kind, form, *texts):
    return {kind: [form(t) for t in texts]}


_C = ("community-list", "community", _community)
_L = ("large-community-list", "large-community", _large)


def _value_lists(prefix, listed, one, two, three):
    kind, leaf, form = listed
    return {
        prefix + "1": _bgp_list(kind, ("permit", _values(leaf, form, one))),
        prefix
        + "2": _bgp_list(
            kind,
            ("permit", _values(leaf, form, one)),
            ("permit", _values(leaf, form, two)),
        ),
        prefix + "BOTH": _bgp_list(kind, ("permit", _values(leaf, form, one, two))),
        prefix
        + "DENY": _bgp_list(
            kind,
            ("deny", _values(leaf, form, one)),
            ("permit", _values(leaf, form, two)),
            ("permit", _values(leaf, form, three)),
        ),
    }


def _target(admin, number):
    return {"route-target": {"as2": [{"global-admin": admin, "local-admin": number}]}}


# name: (container, kind, content without its name)
LISTS = {
    "P4": _prefixes(
        "ipv4",
        ("permit", "10.1.0.0/16", None, 24),
        ("permit", "0.0.0.0/0", None, None),
        ("permit", "10.2.0.0/16", 20, 24),
        ("permit", "10.3.0.0/16", None, None),
        ("permit", "10.4.0.0/16", 17, None),
    ),
    "P6": _prefixes(
        "ipv6",
        ("permit", "2001:db8:1::/48", None, 64),
        ("permit", "::/0", None, None),
        ("permit", "2001:db8:4::/48", 49, None),
    ),
    "H4": _prefixes("ipv4", ("permit", "192.0.2.0/24", None, 32)),
    "H6": _prefixes("ipv6", ("permit", "2001:db8:2::/48", None, 128)),
    "A4": _access("ipv4", "192.0.2.0/24", "10.1.0.0/16"),
    "A6": _access("ipv6", "2001:db8:2::/48"),
    "AM": _access("mac", "02:00:00:00:00:01", "02:00:00:00:00:02"),
    "PATHS": (
        policy.BGP_POLICY,
        "as-path-list",
        {
            "entry": [
                {"sequence": 5, "action": "deny", "regex": "_65010_"},
                {"sequence": 10, "action": "permit", "regex": "^65003"},
                {"sequence": 15, "action": "permit", "regex": "65004$"},
            ]
        },
    ),
    "PATHS1": (
        policy.BGP_POLICY,
        "as-path-list",
        {"entry": [{"sequence": 5, "action": "permit", "regex": "_65003_"}]},
    ),
    "CX": _bgp_list("community-list", ("permit", {"regex": "65003:1.*"})),
    "LX": _bgp_list("large-community-list", ("permit", {"regex": "_65003:1:1.*"})),
    "E1": _bgp_list("extended-community-list", ("permit", _target(65003, 1))),
    "E2": _bgp_list(
        "extended-community-list",
        ("permit", _target(65003, 1)),
        ("permit", _target(65003, 2)),
    ),
    "EDENY": _bgp_list(
        "extended-community-list",
        ("deny", _target(65003, 1)),
        ("permit", _target(65003, 2)),
    ),
    "EX": _bgp_list("extended-community-list", ("permit", {"regex": "RT:65003:.*"})),
}
LISTS.update(_value_lists("C", _C, "65003:1", "65003:2", "65004:1"))
LISTS.update(_value_lists("L", _L, "65003:1:1", "65003:1:2", "65004:1:1"))
ALIASES = {
    "community-alias": dict(alias="NAMED", **_community("65003:1")),
    "large-community-alias": dict(alias="LARGE", **_large("65003:1:1")),
}


def _full(module, value):
    "The leaves of a value, with the module of the clause."
    if module == LIB:
        return value

    def inside(node):
        if isinstance(node, dict):
            return {k: inside(v) for k, v in node.items()}
        return node

    return {module + k: inside(v) for k, v in value.items()}


def _listed(kind, name, how=None):
    value = {"comm-list-name": name}
    if how:
        value["comm-list-name-" + how] = True
    return ("match-" + kind, {"comm-list": value})


# (module, clause, value) of each condition
CONDITIONS = [
    (LIB, "ipv4-address-list", {"list-name": "A4"}),
    (LIB, "ipv6-address-list", {"list-name": "A6"}),
    (LIB, "ipv4-prefix-list", {"list-name": "P4"}),
    (LIB, "ipv6-prefix-list", {"list-name": "P6"}),
    (LIB, "ipv4-next-hop-list", {"list-name": "A4"}),
    (LIB, "ipv6-next-hop-list", {"list-name": "A6"}),
    (LIB, "ipv4-next-hop-prefix-list", {"list-name": "H4"}),
    (LIB, "ipv6-next-hop-prefix-list", {"list-name": "H6"}),
    (LIB, "ipv4-next-hop-type", {"ipv4-next-hop-type": "blackhole"}),
    (LIB, "ipv6-next-hop-type", {"ipv6-next-hop-type": "blackhole"}),
    (LIB, "interface", {"interface": "eth7"}),
    (LIB, "match-metric", {"metric": 7}),
    (LIB, "match-metric", {"metric": 0}),
    (LIB, "match-tag", {"tag": 7}),
    (BGP, "ipv4-nexthop", {"ipv4-address": "192.0.2.9"}),
    (BGP, "ipv6-nexthop", {"ipv6-address": "2001:db8:2::9"}),
    (BGP, "ip-route-source", {"list-name": "A4"}),
    (BGP, "ip-route-source-prefix-list", {"list-name": "H4"}),
    (BGP, "match-vpn-dataplane", {"vpn-dataplane": "mpls"}),
    (BGP, "match-vpn-dataplane", {"vpn-dataplane": "srv6"}),
    (BGP, "match-vpn-dataplane", {"vpn-dataplane": "vxlan"}),
    (BGP, "match-local-preference", {"local-preference": 0}),
    (BGP, "match-local-preference", {"local-preference": 200}),
    (BGP, "match-alias", {"alias": "NAMED"}),
    (BGP, "match-alias", {"alias": "LARGE"}),
    (BGP, "match-origin", {"origin": "egp"}),
    (BGP, "match-origin", {"origin": "incomplete"}),
    (BGP, "rpki", {"rpki": "valid"}),
    (BGP, "rpki", {"rpki": "notfound"}),
    (BGP, "rpki", {"rpki": "invalid"}),
    (BGP, "rpki-extcommunity", {"rpki-extcommunity": "valid"}),
    (BGP, "rpki-extcommunity", {"rpki-extcommunity": "notfound"}),
    (BGP, "rpki-extcommunity", {"rpki-extcommunity": "invalid"}),
    (BGP, "aspa", {"aspa-direction": "upstream", "aspa-state": "valid"}),
    (BGP, "aspa", {"aspa-direction": "downstream", "aspa-state": "unknown"}),
    (BGP, "source-vrf", {"source-vrf": "vrf-red"}),
    (BGP, "source-vrf", {"source-vrf": "default"}),
    (BGP, "peer", {"peer-ipv4-address": "192.0.2.9"}),
    (BGP, "peer", {"peer-ipv6-address": "2001:db8:2::9"}),
    (BGP, "peer", {"peer-interface": "eth7"}),
    (BGP, "peer", {"peer-interface": "SPINES"}),
    (BGP, "peer", {"peer-local": True}),
    (BGP, "src-peer", {"src-peer-ipv4-address": "192.0.2.9"}),
    (BGP, "src-peer", {"src-peer-interface": "SPINES"}),
    (BGP, "src-peer", {"src-peer-ipv6-address": "2001:db8:2::9"}),
    (BGP, "mac-address-list", {"list-name": "AM"}),
    (BGP, "evpn-default-route", {"evpn-default-route": [None]}),
    (BGP, "evpn-l2vni", {"evpn-l2vni": 5010}),
    (BGP, "evpn-l3vni", {"evpn-l3vni": 5010}),
    (BGP, "evpn-rt2-mpls-label1", {"evpn-rt2-mpls-label1": 300}),
    (BGP, "evpn-rt2-mpls-label2", {"evpn-rt2-mpls-label2": 300}),
    (BGP, "evpn-rt5-mpls-label", {"evpn-rt5-mpls-label": 300}),
    (BGP, "evpn-route-type", {"evpn-route-type": "macip"}),
    (BGP, "evpn-route-type", {"evpn-route-type": "multicast"}),
    (BGP, "evpn-route-type", {"evpn-route-type": "prefix"}),
    (BGP, "evpn-route-type", {"evpn-route-type": "ead"}),
    (BGP, "evpn-route-type", {"evpn-route-type": "es"}),
    (BGP, "evpn-rd", {"route-distinguisher": "65003:7"}),
    (BGP, "evpn-rd", {"route-distinguisher": "192.0.2.9:7"}),
    (BGP, "evpn-rd", {"route-distinguisher": "4200000001:7"}),
    (BGP, "match-community-limit", {"community-limit": 2}),
    (BGP, "match-community-limit", {"community-limit": 0}),
    (BGP, "match-extcommunity-limit", {"extcommunity-limit": 2}),
    (BGP, "match-as-path-count", {"as-path-count": 3}),
    (BGP, "as-path-list", {"list-name": "PATHS"}),
    (BGP, "source-protocol", {"source-protocol": "static"}),
    (BGP, "source-protocol", {"source-protocol": "bgp"}),
    (ZEBRA, "ipv4-prefix-length", {"ipv4-prefix-length": 24}),
    (ZEBRA, "ipv6-prefix-length", {"ipv6-prefix-length": 64}),
    (ZEBRA, "ipv4-next-hop-prefix-length", {"ipv4-prefix-length": 24}),
    (ZEBRA, "source-instance", {"source-instance": 7}),
    (ZEBRA, "source-protocol", {"source-protocol": "static"}),
    (PIM, "ipv4-multicast-source", {"ipv4-multicast-source-address": "192.0.2.9"}),
    (PIM, "ipv6-multicast-source", {"ipv6-multicast-source-address": "2001:db8:2::9"}),
    (PIM, "ipv4-multicast-group", {"ipv4-multicast-group-address": "239.1.1.1"}),
    (PIM, "ipv6-multicast-group", {"ipv6-multicast-group-address": "ff1e::1"}),
    (PIM, "ipv4-multicast-source-prefix-list", {"list-name": "H4"}),
    (PIM, "ipv6-multicast-source-prefix-list", {"list-name": "H6"}),
    (PIM, "ipv4-multicast-group-prefix-list", {"list-name": "P4"}),
    (PIM, "ipv6-multicast-group-prefix-list", {"list-name": "P6"}),
    (PIM, "multicast-interface", {"multicast-interface": "eth7"}),
    (PIM, "multicast-source-interface", {"multicast-source-interface": "eth7"}),
]
for _kind, _name in (("community", "C"), ("large-community", "L")):
    for _how in (None, "exact-match", "any"):
        for _list in ("1", "2", "BOTH", "DENY", "X"):
            CONDITIONS.append((BGP,) + _listed(_kind, _name + _list, _how))
for _list in ("E1", "E2", "EDENY", "EX"):
    CONDITIONS.append((BGP,) + _listed("extcommunity", _list))


def _metric(**leaves):
    return {k.replace("_", "-"): v for k, v in leaves.items()}


ACTIONS = [
    (LIB, "ipv4-next-hop", {"ipv4-address": "192.0.2.9"}),
    (LIB, "ipv6-next-hop", {"ipv6-address": "fe80::9"}),
    (LIB, "set-metric", _metric(value=0)),
    (LIB, "set-metric", _metric(value=70)),
    (LIB, "set-metric", _metric(add_metric=70)),
    (LIB, "set-metric", _metric(subtract_metric=70)),
    (LIB, "set-metric", _metric(use_round_trip_time=True)),
    (LIB, "set-metric", _metric(add_round_trip_time=True)),
    (LIB, "set-metric", _metric(subtract_round_trip_time=True)),
    (LIB, "set-metric", _metric(use_igp=True)),
    (LIB, "set-metric", _metric(use_aigp=True)),
    (LIB, "set-min-metric", {"min-metric": 70}),
    (LIB, "set-max-metric", {"max-metric": 7}),
    (LIB, "set-tag", {"tag": 7}),
    (LIB, "set-sr-te-color", {"policy": "70"}),
    (BGP, "distance", {"distance": 7}),
    (BGP, "set-extcommunity-none", {"extcommunity-none": True}),
    (BGP, "set-extcommunity-rt", {"extcommunity-rt": "65003:1 192.0.2.9:7"}),
    (BGP, "set-extcommunity-soo", {"extcommunity-soo": "65003:1"}),
    (BGP, "set-extcommunity-nt", {"extcommunity-nt": "192.0.2.9:0"}),
    (BGP, "set-extcommunity-color", {"extcommunity-color": "00:70 01:80"}),
    (BGP, "ipv4-vpn-address", {"ipv4-address": "192.0.2.9"}),
    (BGP, "ipv6-vpn-address", {"ipv6-address": "2001:db8:2::9"}),
    (BGP, "set-ipv4-nexthop", {"ipv4-nexthop": "192.0.2.9"}),
    (BGP, "set-ipv4-nexthop", {"ipv4-nexthop": "peer-address"}),
    (BGP, "set-ipv4-nexthop", {"ipv4-nexthop": "unchanged"}),
    (BGP, "ipv6-nexthop-global", {"ipv6-address": "2001:db8:2::9"}),
    (BGP, "ipv6-prefer-global", {"preference": True}),
    (BGP, "ipv6-peer-address", {"preference": True}),
    (BGP, "label-index", {"label-index": 7}),
    (BGP, "set-local-preference", {"local-pref": "200"}),
    (BGP, "set-local-preference", {"local-pref": "+70"}),
    (BGP, "set-local-preference", {"local-pref": "-70"}),
    (BGP, "weight", {"weight": 7}),
    (BGP, "set-origin", {"origin": "egp"}),
    (BGP, "originator-id", {"originator-id": "192.0.2.9"}),
    (BGP, "table", {"table": 7}),
    (BGP, "atomic-aggregate", {"atomic-aggregate": [None]}),
    (BGP, "aigp-metric", {"aigp-metric": "70"}),
    (BGP, "aigp-metric", {"aigp-metric": "+70"}),
    (BGP, "aigp-metric", {"aigp-metric": "igp-metric"}),
    (BGP, "as-path-prepend", {"prepend-as-path": "65003 65003"}),
    (BGP, "as-path-prepend", {"prepend-as-path": "65003 65004 65004"}),
    (BGP, "as-path-prepend", {"last-as": 3}),
    (BGP, "as-path-exclude", {"exclude-as-path": "65003 65004"}),
    (BGP, "as-path-exclude", {"exclude-as-path": "all"}),
    (BGP, "as-path-exclude", {"exclude-as-path": "as-path-access-list PATHS"}),
    (BGP, "as-path-replace", {"replace-as-path": "any"}),
    (BGP, "as-path-replace", {"replace-as-path": "65003"}),
    (BGP, "as-path-replace", {"replace-as-path": "65003 65009"}),
    (BGP, "as-path-replace", {"replace-as-path": "as-path-access-list PATHS 65009"}),
    (BGP, "set-community", {"community-string": "65003:1 65004:1 no-export"}),
    (BGP, "set-community", {"community-string": "65003:7 additive"}),
    (BGP, "set-community", {"community-none": True}),
    (BGP, "set-large-community", {"large-community-string": "65003:1:1 65004:1:1"}),
    (BGP, "set-large-community", {"large-community-string": "65003:1:7 additive"}),
    (BGP, "set-large-community", {"large-community-none": True}),
    (
        BGP,
        "aggregator",
        {"aggregator": {"aggregator-asn": 65003, "aggregator-address": "192.0.2.9"}},
    ),
    (BGP, "set-evpn-gateway-ip-ipv4", {"evpn-gateway-ip-ipv4": "192.0.2.9"}),
    (BGP, "set-evpn-gateway-ip-ipv6", {"evpn-gateway-ip-ipv6": "2001:db8:2::9"}),
    (
        BGP,
        "set-extcommunity-evpn-rmac",
        {"extcommunity-evpn-rmac": "02:00:00:00:00:01"},
    ),
    (BGP, "set-evpn-l2vni", {"evpn-l2vni": 5010}),
    (BGP, "set-evpn-l3vni", {"evpn-l3vni": 5010}),
    (BGP, "set-evpn-rt2-mpls-label1", {"evpn-rt2-mpls-label1": 300}),
    (BGP, "set-evpn-rt2-mpls-label2", {"evpn-rt2-mpls-label2": 300}),
    (BGP, "set-evpn-rt2-mpls-label2", {"evpn-rt2-mpls-label2": "none"}),
    (BGP, "set-evpn-rt5-mpls-label", {"evpn-rt5-mpls-label": 300}),
    (
        BGP,
        "set-l3vpn-nexthop-encapsulation",
        {"l3vpn-nexthop-encapsulation": "gre"},
    ),
    (
        BGP,
        "set-l3vpn-nexthop-encapsulation",
        {"l3vpn-nexthop-encapsulation": "gretap"},
    ),
    (OSPF, "metric-type", {"metric-type": "type-1"}),
    (OSPF6, "metric-type", {"metric-type": "type-1"}),
    (OSPF6, "forwarding-address", {"ipv6-address": "2001:db8:2::9"}),
    (ZEBRA, "src-address", {"ipv4-src-address": "192.0.2.9"}),
    (ZEBRA, "src-address", {"ipv6-src-address": "2001:db8:2::9"}),
]
for _what in ("delete", "add", "replace"):
    for _list in ("C1", "C2", "CX", "CDENY"):
        ACTIONS.append((BGP, "comm-list-" + _what, {"comm-list-name-" + _what: _list}))
for _list in ("L1", "L2", "LX", "LDENY"):
    ACTIONS.append((BGP, "large-comm-list-delete", {"comm-list-name": _list}))
for _list in ("E1", "E2", "EDENY", "EX"):
    ACTIONS.append((BGP, "extended-comm-list-delete", {"comm-list-name": _list}))
for _type, _more in (
    ("explicit-bandwidth", {"bandwidth": 100}),
    ("explicit-bandwidth", {"bandwidth": 400000, "two-octet-as-specific": True}),
    ("cumulative-bandwidth", {}),
    ("computed-bandwidth", {}),
):
    ACTIONS.append(
        (
            BGP,
            "set-extcommunity-lb",
            {"extcommunity-lb": dict(_more, **{"lb-type": _type})},
        )
    )


def entry(sequence, conditions=(), actions=(), **more):
    out = dict({"sequence": sequence, "action": "permit"}, **more)
    for clauses, kept, key in (
        (conditions, "match-condition", "condition"),
        (actions, "set-action", "action"),
    ):
        if clauses:
            out[kept] = [
                {key: m + name, "rmap-%s" % kept: _full(m, value)}
                for m, name, value in clauses
            ]
    return out


def document(*entries):
    "The map M, with the lists that it names."
    doc = {policy.RMAP: {"route-map": [{"name": "M", "entry": list(entries)}]}}
    words = set(re.findall(r"[A-Za-z0-9]+", json.dumps(doc)))
    for name, (container, kind, content) in LISTS.items():
        if name in words:
            held = doc.setdefault(container, {}).setdefault(kind, [])
            held.append(dict({"name": name}, **copy.deepcopy(content)))
    for kind, alias in ALIASES.items():
        if alias["alias"] in words:
            doc.setdefault(policy.BGP_POLICY, {})[kind] = [dict(alias)]
    return doc


# The places

UNICAST = ("ipv4-unicast", "ipv6-unicast")
LABELED = ("ipv4-labeled-unicast", "ipv6-labeled-unicast")
MULTICAST = ("ipv4-multicast", "ipv6-multicast")
VPN = ("ipv4-vpn", "ipv6-vpn")
ROUTES = UNICAST + MULTICAST + LABELED + VPN + ("l2vpn-evpn",)
FAMILIES = {
    "rib-policy": UNICAST,
    "network": UNICAST,
    "aggregate": UNICAST,
    "suppress-policy": UNICAST,
    "default-originate": UNICAST + LABELED,
}
# bgpd refuses these route-maps, so there is nothing to compare
NOT_BUILT = [
    (place, family)
    for place in ("import-policy", "export-policy")
    for family in ("ipv4-unreachability", "ipv6-unreachability")
]


def _bgp_places():
    with open(oldformat.PLACES, encoding="utf-8") as f:
        for line in f:
            words = line.split()
            if words[:1] == ["place"] and "-filter" not in words[1]:
                if not words[1].startswith(("ospf", "isis", "kernel")):
                    yield words[1], words[2:]


NEIGHBOR = {place: leaf for leaf, place in policyplaces.NEIGHBOR.items()}
BY_SENDER = policyplaces.RECEIVING


def bindings(place, family):
    """The instance of BGP that binds the map M at place, for each sort of its
    neighbor."""
    where = {"route-map": "M"}
    if place in NEIGHBOR or place == "default-originate":
        leaves = {place: dict(where, enabled=True)}
        if place in NEIGHBOR:
            leaves = {NEIGHBOR[place]: "M"}
        for number in (AS + 1, AS):
            for address in ("198.18.0.2", "2001:db8:18::2"):
                peer = {"address": address, "remote-as": number}
                peer["address-family"] = {family: leaves}
                yield {"neighbor": [peer]}
                if place not in BY_SENDER:
                    break
        return
    prefix = "10.0.0.0/8" if family.startswith("ipv4") else "2001:db8::/32"
    at = {
        "rib-policy": {"rib-route-map": "M"},
        "network": {"network": [dict(where, prefix=prefix)]},
        "static-route": {"network": {"rd-as2": [where]}},
        "aggregate": {"aggregate": [dict(where, prefix=prefix)]},
        "suppress-policy": {
            "aggregate": [{"prefix": prefix, "suppress-route-map": "M"}]
        },
        "redistribute": {"redistribute": [dict(where, protocol="static")]},
        "vpn-leaking-import": {"vpn-leaking": {"import-route-map": "M"}},
        "vpn-leaking-export": {"vpn-leaking": {"export-route-map": "M"}},
        "srv6-sid-export": {"srv6-sid-export": where},
    }
    if place == "ip-prefix-routes":
        yield {"ip-prefix-routes": {family.split("-")[0]: where}}
    else:
        yield {"address-family": {family: at[place]}}


# a group and the neighbor of an interface, for the names that a map asks for
KNOWN = {
    "group": [{"name": "SPINES"}],
    "interface-neighbor": [{"name": "eth7", "remote-as": AS + 1}],
}
OTHER = [
    ("ospf-redistribute", "ipv4-unicast", "router ospf\n redistribute static"),
    (
        "ospf-default-originate",
        "ipv4-unicast",
        "router ospf\n default-information originate",
    ),
    ("ospf6-redistribute", "ipv6-unicast", "router ospf6\n redistribute static"),
    (
        "isis-redistribute",
        "ipv4-unicast",
        "router isis X\n redistribute ipv4 static level-1",
    ),
    (
        "isis-redistribute",
        "ipv6-unicast",
        "router isis X\n redistribute ipv6 static level-1",
    ),
    ("multicast-filter", "ipv4-multicast", "router pim\n join-filter"),
    ("multicast-filter", "ipv6-multicast", "router pim6\n join-filter"),
]


def _instance(*parts):
    "The entries of /vrf with an instance of BGP that has parts."
    bgp = {"autonomous-system": AS}
    for part in (KNOWN,) + parts:
        for key, value in part.items():
            bgp[key] = bgp.get(key, []) + value if key in bgp else value
    red = {"name": "red", "linux-vrf": "vrf-red"}
    return {VRF: [{"name": "default", "frr-bgp:bgp": bgp}, red]}


def contexts(places=None):
    """(place, family, the lines before the section, the entries of /vrf and others)

    places: the ones of BGP alone, and those of the other daemons unless it is
    PAIR_PLACES."""
    for place, families in _bgp_places():
        if places and place not in places:
            continue
        for family in families:
            if places and family not in PAIR_FAMILIES:
                continue
            if (place, family) in NOT_BUILT:
                continue
            for bound in bindings(place, family):
                yield place, family, "", _instance(bound)
    if places == PAIR_PLACES:
        return
    for place, family, line in OTHER:
        yield place, family, "%s route-map M\n!\n" % line, {}
    for family in ("ipv4", "ipv6"):
        yield "install-filter", family + "-unicast", "", {
            VRF: [
                {
                    "name": "default",
                    "frr-zebra:zebra": {
                        "install-filter": {family: {"all-protocols": "M"}}
                    },
                }
            ]
        }
        yield "next-hop-filter", family + "-unicast", "", {
            VRF: [
                {
                    "name": "default",
                    "frr-zebra:zebra": {
                        "next-hop-tracking": {
                            family + "-filter": {"all-protocols": "M"}
                        }
                    },
                }
            ]
        }
        yield "kernel-table-import", family + "-unicast", "", {
            "frr-zebra:zebra": {
                "kernel-table-import": [
                    {
                        "afi-safi": "frr-routing:%s-unicast" % family,
                        "table-id": 7,
                        "route-map": "M",
                    }
                ]
            }
        }


# The table


def _text(data):
    return json.dumps(data, separators=(",", ":"))


def convert(doc, head=""):
    "The containers of /policy and what the binding says, None when it is refused."
    made = topolicy.Conversion(head, doc, {})
    new = made.run()
    if new is None or topolicy.TOP not in new[1]:
        return None, made
    vrfs = [
        {k: v for k, v in e.items() if policyplaces.plain(k) in ("name", "linux-vrf")}
        for e in new[1].get(VRF, [])
    ]
    out = {topolicy.TOP: new[1][topolicy.TOP]}
    if vrfs:
        out[VRF] = vrfs
    return _text(out), made


def _added(place, family):
    "Whether the family is none of those that the place has in every table."
    return family not in FAMILIES.get(place, ROUTES)


def _asks(uses):
    """uses: (place, family, name, neighbor). Its lines. The families that a
    table can lack have lines of their own, behind the others."""
    families, neighbors = {}, {}
    for place, family, name, neighbor in uses:
        key = (_added(place, family), place, name, neighbor)
        held = families.setdefault(key, [])
        if family not in held:
            held.append(family)
    for (added, place, name, neighbor), held in families.items():
        key = (added, place, ",".join(held), name)
        neighbors.setdefault(key, []).append(neighbor)
    for (_, place, held, name), found in sorted(
        neighbors.items(), key=lambda line: line[0][0]
    ):
        yield "ask %s %s %s %s" % (place, held, name, ",".join(found))


def _use(use, place=None, family=None):
    sort = {None: "-", True: "external", False: "internal"}[use.peer]
    neighbor = "%s/%s" % (sort, use.session or "-")
    name = use.new or use.name
    return (place or use.place, family or use.family, name, neighbor)


def _case(name, old, groups):
    old = _text({k: old[k] for k in OLD if k in old})
    for at, (new, uses) in enumerate(groups.items()):
        yield "case %s%s" % (name, "/%d" % (at + 1) if at else "")
        yield "old " + old
        yield "new " + new
        yield from _asks(uses)
        yield ""


def case(name, doc, places=None):
    "The map M of doc at each place that takes it."
    groups = {}
    for place, family, head, bound in contexts(places):
        new, made = convert(dict(copy.deepcopy(doc), **bound), head)
        if new is None:
            continue
        (use,) = [u for u in made.uses if u.kind == "route-map"]
        groups.setdefault(new, []).append(_use(use, place, family))
    # a policy that only an added family has comes behind the others
    ordered = sorted(
        groups.items(), key=lambda group: all(_added(u[0], u[1]) for u in group[1])
    )
    return _case(name, doc, dict(ordered))


def _named(clause):
    value = re.sub(r"[^A-Za-z0-9:.+-]+", " ", _text(clause[2])).strip()
    return "%s%s: %s" % (clause[0].split("-")[1] + " ", clause[1], value)


MARK = (BGP, "set-large-community", {"large-community-string": "65001:9:9 additive"})


def chains():
    "Entries that go on, and one that reads what another one wrote."
    tag = (LIB, "match-tag", {"tag": 7})
    yield "an empty map", [], None
    yield "every route", [entry(10)], None
    yield "a deny first", [
        entry(10, [tag], action="deny"),
        entry(20, [], [ACTIONS[13]]),
    ], None
    yield "on to the next entry", [
        entry(10, [tag], [ACTIONS[13]], **{"exit-policy": "next"}),
        entry(20, [(LIB, "ipv4-prefix-list", {"list-name": "P4"})]),
    ], None
    yield "on behind the last entry", [
        entry(10, [tag], [ACTIONS[13]], **{"exit-policy": "next"}),
    ], None
    yield "a tag that an entry before wrote", [
        entry(10, [], [(LIB, "set-tag", {"tag": 7})], **{"exit-policy": "next"}),
        entry(20, [tag]),
    ], None


EVPN_ACTIONS = [a for a in ACTIONS if "evpn" in a[1]]
GOES_ON = {"exit-policy": "next"}


def _fields(name):
    "The actions on the fields of an EVPN route whose names end with name."
    return next(a for a in EVPN_ACTIONS if a[1].endswith(name))


def fields():
    "Fields that some EVPN routes have both, and some one of them."
    tag = (LIB, "set-tag", {"tag": 7})
    mac = [_fields("rmac"), _fields("label1"), tag]
    yield "evpn router-mac beside rt2-mpls-label1", [entry(10, [], mac)]
    gateway = [_fields("ipv4"), _fields("l3vni"), tag]
    yield "evpn gateway-ip beside l3vni, and on", [
        entry(10, [], gateway, **GOES_ON),
        entry(20),
    ]


def evpn():
    "Two and three fields of an EVPN route in one entry, that ends or goes on."
    types = [{"evpn-route-type": one} for one in ("macip", "prefix")]
    asked = [[]] + [
        [c]
        for c in CONDITIONS
        if c[1] in ("evpn-l3vni", "ipv4-prefix-list") or c[2] in types
    ]
    for count in (2, 3):
        for some in itertools.combinations(EVPN_ACTIONS, count):
            names = ", ".join(_named(a) for a in some)
            for conditions in asked:
                name = "%s%s" % (names, "".join(" of " + _named(c) for c in conditions))
                yield "evpn " + name, document(entry(10, conditions, list(some)))
                yield "evpn on " + name, document(
                    entry(10, conditions, list(some), **GOES_ON), entry(20)
                )


def shared():
    "One map at an EVPN neighbor and at the prefix routes of a tenant."
    for version, more in itertools.product(("ipv4", "ipv6"), ({}, GOES_ON)):
        family = version + "-unicast"
        entries = [entry(10, [], [_fields(version)], **more), entry(20)]
        doc = document(*entries[: 1 + len(more)])
        groups = {}
        for place in ("import-policy", "export-policy"):
            for peer in bindings(place, "l2vpn-evpn"):
                (tenant,) = bindings("ip-prefix-routes", family)
                bound = _instance(peer, tenant)
                new, made = convert(dict(copy.deepcopy(doc), **bound))
                uses = [_use(u) for u in made.uses if u.kind == "route-map"]
                groups.setdefault(new, []).extend(uses)
        name = "evpn gateway-ip %s at a neighbor and a tenant" % version
        yield from _case(name + (", and on" if more else ""), doc, groups)


def singles():
    for clause in CONDITIONS:
        yield "from " + _named(clause), document(entry(10, [clause]))
    for clause in ACTIONS:
        yield "action " + _named(clause), document(entry(10, [], [clause]))
    for name, entries, _ in chains():
        yield name, document(*entries)
    for name, entries in fields():
        yield name, document(*entries)


PAIR_PLACES = ("import-policy", "export-policy", "network")
PAIR_FAMILIES = ("ipv4-unicast", "ipv6-unicast", "ipv4-vpn", "l2vpn-evpn")


def pairs(others):
    """Two clauses: in one entry, and one behind the other. others: those that
    the other daemons have."""
    goes_on = {"exit-policy": "next"}
    actions, conditions = (
        [c for c in some if not (others and c[0] == BGP)]
        for some in (ACTIONS, CONDITIONS)
    )
    for one, two in itertools.product(actions, repeat=2):
        name = "%s, %s" % (_named(one), _named(two))
        if one[1] < two[1]:
            yield "beside " + name, document(entry(10, [], [one, two]))
        yield "behind " + name, document(
            entry(10, [], [one], **goes_on), entry(20, [], [two])
        )
    for one, two in itertools.product(actions, conditions):
        yield "read %s, %s" % (_named(one), _named(two)), document(
            entry(10, [], [one], **goes_on), entry(20, [two])
        )
    for one, two in itertools.combinations(conditions, 2):
        if one[1] != two[1]:
            yield "both %s, %s" % (_named(one), _named(two)), document(
                entry(10, [one, two])
            )


def stored(path):
    "The route-maps of a file at the places that it binds them to."
    with open(path, encoding="utf-8") as f:
        head, body, line = conffile.split_text(f.read())
    if body is None:
        return
    doc = classic.section_data(body, line)
    new, made = convert(doc, head)
    if new is None:
        return
    uses = [u for u in made.uses if u.kind == "route-map"]
    asks = [
        _use(u, *site)
        for u in uses
        if u.family or u.place in policyplaces.IGP
        for site in policyplaces.sites(u, head)
    ]
    yield from _case(path, doc, {new: asks})


def table(cases=None):
    for name, doc in cases or singles():
        yield from case(name, doc)
    if not cases:
        yield from shared()


HEAD = "# Written by tests/tools/policy_old_new.py, read by tests/lib/policy_old_new.h."


def main(args):
    print(HEAD + "\n")
    if not args:
        lines = table()
    elif args[0] in ("pairs", "pairs-others"):
        # one part of several: pairs 0/8
        others = args[0] == "pairs-others"
        part, parts = [int(n) for n in (args[1:] or ["0/1"])[0].split("/")]
        some = itertools.islice(pairs(others), part, None, parts)
        places = ("no place of BGP",) if others else PAIR_PLACES
        lines = (x for name, doc in some for x in case(name, doc, places))
    elif args == ["evpn"]:
        lines = (x for name, doc in evpn() for x in case(name, doc, PAIR_PLACES))
    else:
        lines = (line for path in args for line in stored(path))
    for line in lines:
        print(line)


if __name__ == "__main__":
    main(sys.argv[1:])
