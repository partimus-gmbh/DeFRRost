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

import glob
import importlib.util
import json
import os
import re

import yangtree

# The root list of VRFs (frr-vrf), which holds every instance but views.
VRF = "frr-vrf:vrf"
# The vrf entry that holds the instance of the default VRF.
DEFAULT_VRF = "default"
# The longest VRF name the kernel takes. A classic VRF of a longer name
# has no Linux VRF, so no vrf entry can name it.
IFNAMSIZ = 15
VRF_NAME = "a VRF name of more than 15 characters"


def _load_migrate():
    """tools/vrf-migrate/migrate.py, the one place of the rules that derive
    a vrf entry's type."""
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "vrf-migrate", "migrate.py"
    )
    spec = importlib.util.spec_from_file_location("vrf_migrate", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_migrate = _load_migrate()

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


def linux_vrf(entry):
    "The Linux VRF of a vrf entry: its linux-vrf, else its name."
    return entry.get("linux-vrf", entry["name"])


def vrf_entry(doc, vrf, make=True):
    """The entry of doc's vrf list whose Linux VRF is vrf. Where there is
    none: None, or with make a new entry of the VRF's name, default
    first."""
    entries = doc.setdefault(VRF, []) if make else doc.get(VRF, [])
    for entry in entries:
        if linux_vrf(entry) == vrf:
            return entry
    if not make:
        return None
    entry = {"name": vrf}
    if vrf == DEFAULT_VRF:
        entries.insert(0, entry)
    else:
        entries.append(entry)
    return entry


# a type and what it permits: (underlay, tenant)
_TYPE_FLAGS = {t: k for k, t in _migrate.TYPES.items()}


def with_types(doc):
    """doc with the type each vrf entry's configuration needs, by the rules
    of tools/vrf-migrate (entry_type()). A type written is kept where it
    permits more: the converter adds what a configuration needs and never
    takes a permission away."""
    svc = doc.get(_migrate.SVC) or {}
    underlays = {d.get("underlay-vrf") for d in svc.get("domain") or []}
    vpls_vrfs = {v.get("vrf") for v in svc.get("vpls") or []}
    entries = doc.get(VRF) or []
    for i, entry in enumerate(entries):
        need = _TYPE_FLAGS[_migrate.entry_type(entry, underlays, vpls_vrfs)]
        has = _TYPE_FLAGS[None if entry.get("type") == "plain" else entry.get("type")]
        want = _migrate.TYPES[(need[0] or has[0], need[1] or has[1])]
        if want is None or entry.get("type") == want:
            continue
        rest = {k: v for k, v in entry.items() if k != "type"}
        entries[i] = _migrate._with_after(rest, ("name",), "type", want)
    return doc


def place_instance(doc, kind, name, tree):
    """Put an instance's subtree into the document. The only place that
    knows where an instance lives in the model: the base instance is the
    bgp of the vrf entry default, a view is an entry of the view list of
    frr-bgp:bgp, the instance of a VRF is the bgp of the vrf entry of that
    name."""
    if kind == "view":
        views = doc.setdefault("frr-bgp:bgp", {}).setdefault("view", [])
        entry = {"name": name}
        entry.update(tree)
        views.append(entry)
        return
    if kind == "base":
        name = DEFAULT_VRF
    elif kind != "vrf":
        raise ValueError("instance kind %s" % kind)
    entries = doc.setdefault(VRF, [])
    for entry in entries:
        if entry["name"] == name:
            merged = dict(tree)
            merged.update(entry.get("frr-bgp:bgp", {}))
            entry["frr-bgp:bgp"] = merged
            return
    entry = {"name": name, "frr-bgp:bgp": tree}
    if name == DEFAULT_VRF:
        entries.insert(0, entry)
    else:
        entries.append(entry)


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


def document(result, pins=None):
    """The model data of a classic.Result: a dict, empty when the file has
    no BGP. With the RDs of import sources (source_rds()), pins as
    there."""
    return document_rds(result, pins)[0]


def document_rds(result, pins=None):
    """document() and what source_rds() returns: (doc, pins, notes)."""
    doc = {}
    for inst in result.instances.values():
        place_instance(doc, inst.kind, inst.name, instance_tree(inst))
    tree = dict(result.all_instances)
    if result.interfaces:
        tree["interface"] = [
            dict({"name": name}, **leaves) for name, leaves in result.interfaces.items()
        ]
    place_all_instances(doc, tree)
    pins, notes = source_rds(doc, pins)
    with_types(doc)
    return doc, pins, notes


# ---------------------------------------------------- RDs of import sources

# The leaves of a family's vpn-leaking that make it leak with the VPN table
# or import from instances: a family with one keeps no RD of a source.
_LEAKING = (
    "import-from-instance",
    "import-route-target",
    "export-label",
    "export-label-allocation",
    "export-next-hop",
)


def _vrf_bgps(doc):
    """The bgp of each vrf entry of doc that has one, by the entry's name."""
    return {
        entry["name"]: entry["frr-bgp:bgp"]
        for entry in doc.get(VRF, [])
        if "frr-bgp:bgp" in entry
    }


def _leaking(bgp, family):
    return bgp.get("address-family", {}).get(family, {}).get("vpn-leaking", {})


def leaks_nothing(vpn):
    """vpn (a vpn-leaking container) neither imports nor leaks with the VPN
    table."""
    if vpn.get("export-to-vpn") is True or vpn.get("import-from-vpn") is True:
        return False
    return not any(vpn.get(leaf) for leaf in _LEAKING)


def _rd_texts(node, out):
    """The ADMIN:NUMBER of every RD and route target below node."""
    if isinstance(node, dict):
        for admin, num in (
            ("administrator", "assigned-number"),
            ("global-admin", "local-admin"),
        ):
            if admin in node and num in node:
                out.add("%s:%s" % (node[admin], node[num]))
        for value in node.values():
            _rd_texts(value, out)
    elif isinstance(node, list):
        for value in node:
            _rd_texts(value, out)
    return out


def _new_rd(bgp, base, used):
    """An RD for a source: ROUTER-ID:N with the router ID of the instance,
    else of the default instance, else AS:N; N the lowest from 1 that
    gives none of used."""
    router_id = bgp.get("router-id") or (base or {}).get("router-id")
    asn = bgp["autonomous-system"]
    if router_id:
        case, admin = "ipv4", router_id
    else:
        case, admin = ("as2" if asn <= 65535 else "as4"), asn
    num = 1
    while "%s:%d" % (admin, num) in used:
        num += 1
    return {case: {"administrator": admin, "assigned-number": num}}


def _rd_text(rd):
    (value,) = rd.values()
    return "%s:%s" % (value["administrator"], value["assigned-number"])


def source_rds(doc, pins=None):
    """Write export-route-distinguisher on each family of a vrf entry that
    another entry imports (import-from-instance) and that has none: the
    model needs it, classic generates one from the router ID and an index
    of the order the instances were made. The RD is the one pinned for the
    family, else the one of the instance's other family, else a new one
    (_new_rd()) that is no RD or route target of doc and no RD pinned. The
    sources take new RDs in the order of their names (default first), so
    the RDs follow from the configuration, not from the order of its
    blocks.

    pins: {(vrf name, family): RD} of a state before (an RD written stays
    as long as the instance does, so that a later source does not move it
    and an import made again finds it). A pinned family that is no source
    any more keeps its RD while it neither imports nor leaks with the VPN
    table (leaks_nothing()). Returns (pins, notes): the pins of the entries
    that still have a bgp, and a line per entry that got a new RD."""
    bgps = _vrf_bgps(doc)
    sources = set()
    for name, bgp in bgps.items():
        for family in bgp.get("address-family", {}):
            for entry in _leaking(bgp, family).get("import-from-instance", []):
                src = entry["instance"]
                if src in bgps and src != name:
                    sources.add((src, family))
    pins = {k: v for k, v in (pins or {}).items() if k[0] in bgps}
    used = _rd_texts(doc, set()) | {_rd_text(rd) for rd in pins.values()}
    of_instance = {name: rd for (name, _), rd in sorted(pins.items())}
    made = {}
    for name, family in sorted(
        sources | set(pins),
        key=lambda k: (k[0] != DEFAULT_VRF, k[0], FAMILY_ORDER.index(k[1])),
    ):
        bgp = bgps[name]
        vpn = _leaking(bgp, family)
        if "export-route-distinguisher" in vpn:
            continue
        if (name, family) not in sources and not leaks_nothing(vpn):
            continue
        rd = pins.get((name, family)) or of_instance.get(name)
        if rd is None:
            rd = _new_rd(bgp, bgps.get(DEFAULT_VRF), used)
            used.add(_rd_text(rd))
            of_instance[name] = rd
        if (name, family) not in pins:
            made.setdefault(name, []).append(family)
        pins[(name, family)] = rd
        afs = bgp.setdefault("address-family", {})
        afs.setdefault(family, {}).setdefault("vpn-leaking", {})[
            "export-route-distinguisher"
        ] = json.loads(json.dumps(rd))
        bgp["address-family"] = {f: afs[f] for f in _ordered_families(afs)}
    notes = [
        "RD %s written on vrf %s (%s), which another instance imports"
        % (_rd_text(pins[(name, families[0])]), name, ", ".join(families))
        for name, families in sorted(made.items())
    ]
    return pins, notes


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
    "allow-own-as-route-map": ("route-map", "bgp-allow-own-as"),
}
# the route-maps of the entries of a family's lists, by the list
_ENTRY_BINDINGS = {
    ("vpn-leaking", "import-route-map"): "bgp-leak",
    ("vpn-leaking", "export-route-map"): "bgp-leak",
    ("default-originate", "route-map"): "bgp-default-originate",
    ("network", "route-map"): "bgp-network",
    ("aggregate", "route-map"): "bgp-aggregate",
    ("aggregate", "suppress-route-map"): "bgp-suppress",
    ("conditional-advertisement", "advertise-route-map"): "bgp-advertise",
    ("conditional-advertisement", "condition-route-map"): "bgp-condition",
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


def _module_names(node, members, values):
    """The modules of a document's member names and of its string values
    of the form module:name (identities)."""
    if isinstance(node, dict):
        for key, value in node.items():
            if ":" in key:
                members.add(key.split(":", 1)[0])
            _module_names(value, members, values)
    elif isinstance(node, list):
        for value in node:
            _module_names(value, members, values)
    elif isinstance(node, str) and ":" in node:
        values.add(node.split(":", 1)[0])


def _module_file(name, yang_dirs):
    for d in yang_dirs:
        found = glob.glob(os.path.join(d, name + ".yang")) + sorted(
            glob.glob(os.path.join(d, name + "@*.yang"))
        )
        if found:
            return found[0]
    return None


def _top_statements(text):
    """The top-level data nodes of a module's text: {name: the text of the
    statement's body up to its first substatement that opens a block}."""
    out = {}
    for m in re.finditer(
        r"^  (?:container|list|leaf|leaf-list|choice|anydata|anyxml)\s+([\w.-]+)\s*\{",
        text,
        re.M,
    ):
        end = text.find("{", m.end())
        out[m.group(1)] = text[m.end() : end if end >= 0 else len(text)]
    return out


def model_driven(top, yang_dirs):
    """Whether the top-level node top ("module:node") is model-driven
    (frr-cli.yang), the only top-level nodes mgmtd takes in a section, as
    the first of yang_dirs that has the module says: the module is marked,
    or the node's own statement is. A module no directory has is left to
    yanglint, which says that it is missing."""
    name, _, node = top.partition(":")
    path = _module_file(name, yang_dirs)
    if path is None:
        return True
    with open(path) as f:
        text = f.read()
    if name == "frr-cli":
        found = re.search(r"^\s*prefix\s+\"?([\w.-]+)\"?\s*;", text, re.M)
    else:
        found = re.search(
            r"\bimport\s+frr-cli\s*\{[^}]*?\bprefix\s+\"?([\w.-]+)\"?\s*;", text
        )
    if not found:
        return False
    mark = r"^\s*%s:model-driven\s*;" % re.escape(found.group(1))
    if re.search(r"^  %s:model-driven\s*;" % re.escape(found.group(1)), text, re.M):
        return True
    body = _top_statements(text).get(node)
    return body is not None and re.search(mark, body, re.M) is not None


def module_files(doc, yang_dirs):
    """The YANG files of every module a document (RFC 7951 JSON) names, for
    yanglint: the module of every member name and of every identity value,
    each from the first of yang_dirs that has it. A member's module that
    no directory has is given by name, so that yanglint says it is
    missing. A value's is left out: a value like an RD is no identity."""
    members, values = set(), set()
    _module_names(doc, members, values)
    files = []
    for name in sorted(members | values):
        path = _module_file(name, yang_dirs)
        if path is None and name in members:
            path = name + ".yang"
        if path is not None and path not in files:
            files.append(path)
    for path in list(files):
        for name in default_identities(path):
            found = _module_file(name, yang_dirs)
            if found is not None and found not in files:
                # the module of an identity comes before the one that needs it
                files.insert(0, found)
    return files


def default_identities(path):
    """The modules of the identities that a module has as defaults: libyang
    takes such a default only when the module of the identity is loaded for
    itself, not as an import alone."""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        tree = yangtree.parse(f.read())
    names = {}
    for stmt in tree.all("import"):
        names[stmt.one("prefix").arg] = stmt.arg
    out = {
        names[stmt.arg.split(":", 1)[0]]
        for _, stmt in yangtree.walk(tree)
        if stmt.keyword == "default"
        and ":" in stmt.arg
        and stmt.arg.split(":", 1)[0] in names
    }
    return sorted(out)
