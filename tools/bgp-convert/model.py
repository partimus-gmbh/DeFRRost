# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Writing the classic state of classic.py as the fork's model data (the JSON
of a YANG section, RFC 7951).

Values are written where classic configuration set them. The one place
where the model's inheritance and the classic order of lines differ, the
families a peer is in, is written as the smallest set of admin-state
leaves under which the model's inheritance (neighbor, its group,
neighbor-defaults, the leaf's default) gives each peer the families the
classic lines left it in.
"""

import json

# The l3vpn that holds the instance of the default VRF.
DEFAULT_L3VPN = "default"

# The families a neighbor is in when no layer says (YANG defaults of
# neighbor-defaults/address-family/*/admin-state).
MODEL_DEFAULT_ACTIVE = {"ipv4-unicast"}

# Order of the families in the output, as in the YANG.
FAMILY_ORDER = [
    "ipv4-unicast",
    "ipv4-multicast",
    "ipv4-labeled-unicast",
    "ipv6-unicast",
    "ipv6-multicast",
    "ipv6-labeled-unicast",
    "ipv4-vpn",
    "ipv6-vpn",
    "ipv4-flowspec",
    "ipv6-flowspec",
    "ipv4-unreachability",
    "ipv6-unreachability",
    "l2vpn-evpn",
    "link-state",
]


def place_instance(doc, kind, name, tree):
    """Put an instance's subtree into the document. The only place that
    knows where an instance lives in the model: the base instance is the
    bgp of the l3vpn named default, a view is an entry of the view list of
    frr-bgp:bgp, the instance of a VRF is the bgp of the l3vpn of that
    name."""
    if kind == "view":
        views = doc.setdefault("frr-bgp:bgp", {}).setdefault("view", [])
        entry = {"name": name}
        entry.update(tree)
        views.append(entry)
        return
    if kind == "base":
        name = DEFAULT_L3VPN
    elif kind != "vrf":
        raise ValueError("instance kind %s" % kind)
    l3vpns = doc.setdefault("frr-services:services", {}).setdefault("l3vpn", [])
    for entry in l3vpns:
        if entry["name"] == name:
            merged = dict(tree)
            merged.update(entry["frr-bgp:bgp"])
            entry["frr-bgp:bgp"] = merged
            return
    entry = {"name": name, "frr-bgp:bgp": tree}
    if name == DEFAULT_L3VPN:
        l3vpns.insert(0, entry)
    else:
        l3vpns.append(entry)


def place_all_instances(doc, tree):
    """Settings for all instances (all-instances of the base container)."""
    if tree:
        doc.setdefault("frr-bgp:bgp", {})["all-instances"] = tree


def _ordered_families(families):
    unknown = set(families) - set(FAMILY_ORDER)
    if unknown:
        raise ValueError("families without a place: %s" % sorted(unknown))
    return [f for f in FAMILY_ORDER if f in families]


def _activation(inst):
    """admin-state leaves per peer and per neighbor-defaults: dicts of
    family to "enable" or "disable"."""
    families = set(inst.default_af) | MODEL_DEFAULT_ACTIVE
    for peer in list(inst.groups.values()) + list(inst.peers.values()):
        families |= peer.active
    families = {f for f in families if inst.has_family(f)}

    defaults = {}
    for family in families:
        on = family in inst.default_af
        if on != (family in MODEL_DEFAULT_ACTIVE):
            defaults[family] = "enable" if on else "disable"

    def resolved_default(family):
        return family in inst.default_af

    per_peer = {}
    for group in inst.groups.values():
        per_peer[id(group)] = {
            f: ("enable" if f in group.active else "disable")
            for f in families
            if (f in group.active) != resolved_default(f)
        }
    for peer in inst.peers.values():
        group = inst.groups.get(peer.group) if peer.group else None
        explicit = {}
        for family in families:
            if group is not None:
                inherited = family in group.active
            else:
                inherited = resolved_default(family)
            if (family in peer.active) != inherited:
                explicit[family] = "enable" if family in peer.active else "disable"
        per_peer[id(peer)] = explicit
    return defaults, per_peer


def _peer_tree(peer, key_name, admin):
    entry = {key_name: peer.key}
    if peer.group:
        entry["group"] = peer.group
    entry.update(peer.leaves)
    afs = {}
    for family in _ordered_families(set(peer.af) | set(admin)):
        tree = {}
        if family in admin:
            tree["admin-state"] = admin[family]
        tree.update(peer.af.get(family, {}))
        if tree:
            afs[family] = tree
    if afs:
        entry["address-family"] = afs
    return entry


def instance_tree(inst):
    """The model subtree of one classic instance."""
    tree = {"autonomous-system": inst.asn}
    leaves = dict(inst.leaves)
    if "router-id" in leaves:
        tree["router-id"] = leaves.pop("router-id")
    defaults, per_peer = _activation(inst)
    if defaults:
        nd = leaves.setdefault("neighbor-defaults", {})
        afs = nd.setdefault("address-family", {})
        for family in _ordered_families(defaults):
            afs[family] = {"admin-state": defaults[family]}
    if inst.ranges:
        dynamic = leaves.setdefault("dynamic-neighbors", {})
        dynamic["range"] = [
            {"prefix": str(net), "group": name}
            for net, (name, _, _) in inst.ranges.items()
        ]
    tree.update(leaves)
    groups = [_peer_tree(g, "name", per_peer[id(g)]) for g in inst.groups.values()]
    neighbors = [
        _peer_tree(p, "address", per_peer[id(p)])
        for p in inst.peers.values()
        if p.kind == "neighbor"
    ]
    ifaces = [
        _peer_tree(p, "interface", per_peer[id(p)])
        for p in inst.peers.values()
        if p.kind == "interface-neighbor"
    ]
    if groups:
        tree["group"] = groups
    if neighbors:
        tree["neighbor"] = neighbors
    if ifaces:
        tree["interface-neighbor"] = ifaces
    afs = {f: inst.af[f] for f in _ordered_families(inst.af) if inst.af[f]}
    if afs:
        tree["address-family"] = afs
    return tree


def document(result):
    """The model data of a classic.Result: a dict, empty when the file has
    no BGP."""
    doc = {}
    for inst in result.instances.values():
        place_instance(doc, inst.kind, inst.name, instance_tree(inst))
    tree = dict(result.all_instances)
    if result.interfaces:
        tree["interface"] = [
            dict({"name": name}, **leaves) for name, leaves in result.interfaces.items()
        ]
    place_all_instances(doc, tree)
    return doc


def dumps(doc):
    """The JSON text of a section, as the existing converted files have it."""
    return json.dumps(doc, indent=2)


# The leaves of a family that bind a policy object, as classic.py records
# their names: leaf -> (kind, context). The list kinds are keyed by the
# family's address family.
_FAMILY_BINDINGS = {
    "import-route-map": ("route-map", "bgp-import"),
    "export-route-map": ("route-map", "bgp-export"),
    "import-prefix-list": ("prefix-list", None),
    "export-prefix-list": ("prefix-list", None),
    "import-access-list": ("access-list", None),
    "export-access-list": ("access-list", None),
    "import-as-path-list": ("as-path-list", None),
    "export-as-path-list": ("as-path-list", None),
    "unsuppress-route-map": ("route-map", "bgp-unsuppress"),
    "rib-route-map": ("route-map", "bgp-rib"),
}
# the route-maps of the entries of a family's lists, by the list
_ENTRY_BINDINGS = {
    ("vpn-leaking", "import-route-map"): "bgp-leak",
    ("vpn-leaking", "export-route-map"): "bgp-leak",
    ("default-originate", "route-map"): "bgp-default-originate",
    ("network", "route-map"): "bgp-network",
    ("aggregate", "route-map"): "bgp-aggregate",
    ("aggregate", "suppress-route-map"): "bgp-suppress",
}


def bindings(doc):
    """The names the BGP of model data binds, as classic.Result.refs
    records those of its text: (0, text, kind, key, context)."""
    out = []

    def walk(node, family, parent):
        if isinstance(node, list):
            for item in node:
                walk(item, family, parent)
            return
        if not isinstance(node, dict):
            return
        af = "ipv6" if family and family.startswith("ipv6") else "ipv4"
        for leaf, value in node.items():
            if leaf in FAMILY_ORDER:
                walk(value, leaf, leaf)
                continue
            text = "%s %s" % (leaf, value)
            group = parent
            if parent.startswith("redistribute"):
                group = "redistribute"
            elif parent.startswith("rd-"):
                group = "network"
            if (group, leaf) in _ENTRY_BINDINGS:
                context = _ENTRY_BINDINGS[(group, leaf)]
                out.append((0, text, "route-map", value, context))
            elif group == "redistribute" and leaf == "route-map":
                out.append((0, text, "route-map", value, "bgp-redistribute"))
            elif family and leaf in _FAMILY_BINDINGS:
                kind, context = _FAMILY_BINDINGS[leaf]
                key = (af, value) if kind in ("prefix-list", "access-list") else value
                out.append((0, text, kind, key, context))
            else:
                walk(value, family, leaf)

    walk(doc, None, "")
    return out
