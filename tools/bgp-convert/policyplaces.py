# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Where a configuration names a route-map or a list: the leaves of the
section and the classic lines, each with its place, its families and the
line it stands on.
"""

import bisect
import functools
import ipaddress
import json
import re
from json.decoder import scanstring

import oldformat
import policyforms

# leaves of a neighbor, a group or the defaults of all neighbors
NEIGHBOR = {
    "import-route-map": "import-policy",
    "export-route-map": "export-policy",
    "unsuppress-route-map": "unsuppress-policy",
    "allow-own-as-route-map": "allow-own-as-policy",
    "advertise-route-map": "advertise-policy",
    "condition-route-map": "condition-policy",
}
NEIGHBORS = ("neighbor", "interface-neighbor", "group", "neighbor-defaults")

# by the container or list around a leaf route-map
AROUND = {
    "default-originate": "default-originate",
    "network": "network",
    "aggregate": "aggregate",
    "redistribute": "redistribute",
    "srv6-sid-export": "srv6-sid-export",
    "rd-as2": "static-route",
    "rd-ipv4": "static-route",
    "rd-as4": "static-route",
    "kernel-table-import": "kernel-table-import",
}
FILTERS = {"install-filter": "install-filter", "next-hop-tracking": "next-hop-filter"}

# the places where a peer of the route is this router itself
OWN_ROUTES = ("network", "aggregate", "redistribute", "default-originate")
# the route is made for the question there and stands in no table
MADE = ("network", "static-route", "aggregate", "redistribute", "default-originate")
# the question is asked as one about a route of this router, whoever sent it
ASKED_AS_OWN = ("suppress-policy", "srv6-sid-export")
# what a route-map sees of the route there, all else is empty
SEEN = {"suppress-policy": {"from/family", "from/prefix-list", "from/protocol"}}
# what such an empty route has: a condition on it was true for every one
EMPTY_ROUTE = {
    "from/origin": "igp",
    "from/metric": 0,
    "from/local-preference": 0,
    "from/tag": 0,
}
# what no route has at a place, so that a condition on it was never true there
_BY_HAND = ("network", "static-route", "aggregate")
NOWHERE = {
    "from/protocol": _BY_HAND,
    "from/next-hop/type": _BY_HAND,
    "from/next-hop/interface": _BY_HAND,
    "from/source-vrf": _BY_HAND
    + ("redistribute", "vpn-leaking-export", "condition-policy"),
    "from/vpn-dataplane": ("static-route",),
}
SENDING = ("export-policy", "unsuppress-policy")
# the routes of a neighbor as they come
RECEIVING = ("import-policy", "allow-own-as-policy")
# what is written there goes to a neighbor
SENT = SENDING + ("advertise-policy",)
# a route that nothing decides empties the kernel there
CLOSED = ("rib-policy", "install-filter", "next-hop-filter")
IGP = ("OSPF", "OSPF6", "ISIS")
# a policy says yes or no there, and what else it does is lost (sites())
DECIDING = (
    "allow-own-as-policy",
    "condition-policy",
    "suppress-policy",
    "srv6-sid-export",
    "next-hop-filter",
    "kernel-table-import",
    "ospf-default-originate",
    "multicast-filter",
)

IPV4 = "ipv4"
IPV6 = "ipv6"


class Use:
    """One place that names a route-map or a list: kind (route-map,
    prefix-list), its name, the place, the family of the routes there or
    None, the line it stands on and the settings of its neighbor."""

    def __init__(self, kind, name, place, family, line, path=(), peer=None):
        self.kind = kind
        self.name = name
        self.place = place
        self.family = family
        self.line = line
        self.path = path
        self.peer = peer
        self.session = None
        # the policy or list that it names afterwards, where that is another one
        self.new = None

    @property
    def daemon(self):
        if self.place in ("install-filter", "next-hop-filter", "kernel-table-import"):
            return "ZEBRA"
        return self.place if self.place.isupper() else "BGP"

    def __str__(self):
        return "%s%s" % (self.place, " " + self.family if self.family else "")


def plain(name):
    "The name of a member without its module."
    return name.split(":", 1)[-1]


def lines_of(text, first=1):
    """The line of each member of the JSON object in text: {path: line},
    a path of plain names and list positions."""
    out = {}
    skip = re.compile(r"[\s,:]*")
    word = re.compile(r"[^\s,\]}]+")

    ends = [m.start() for m in re.finditer("\n", text)]

    def line(pos):
        return first + bisect.bisect_left(ends, pos)

    def value(pos, path):
        pos = skip.match(text, pos).end()
        out[path] = line(pos)
        if text[pos] == '"':
            return scanstring(text, pos + 1)[1]
        if text[pos] not in "{[":
            return word.match(text, pos).end()
        close = "}" if text[pos] == "{" else "]"
        listed = text[pos] == "["
        pos += 1
        at = 0
        while True:
            pos = skip.match(text, pos).end()
            if text[pos] == close:
                return pos + 1
            if listed:
                pos = value(pos, path + (at,))
                at += 1
                continue
            start = pos
            key, pos = scanstring(text, pos + 1)
            pos = value(pos, path + (plain(key),))
            out[path + (plain(key),)] = line(start)

    if text.strip():
        value(0, ())
    return out


def _family(path):
    names = [p for p in path if isinstance(p, str)]
    for at, name in enumerate(names):
        if name == "address-family" and at + 1 < len(names):
            return names[at + 1]
        if name in ("ip-prefix-routes", "install-filter") and at + 1 < len(names):
            return names[at + 1] + "-unicast"
        if name == "next-hop-tracking":
            return names[at + 1].replace("-filter", "") + "-unicast"
    return None


def _table_family(around):
    "The family of the routes that a kernel table gives, by its entry."
    entry = {plain(k): v for k, v in around[-1].items()}
    if "afi-safi" not in entry:
        return None
    # the two RIBs of a family take the same routes of the kernel
    return plain(entry["afi-safi"]).replace("multicast", "unicast")


def _place(path):
    """The place of a leaf that names a route-map, by its path, or None."""
    names = [p for p in path if isinstance(p, str)]
    leaf = names[-1]
    if leaf == "rib-route-map":
        return "rib-policy"
    if leaf == "suppress-route-map":
        return "suppress-policy"
    if "vpn-leaking" in names:
        return "vpn-leaking-" + leaf.split("-")[0]
    if "ip-prefix-routes" in names:
        return "ip-prefix-routes"
    for name, place in FILTERS.items():
        if name in names:
            return place
    if any(n in names for n in NEIGHBORS) and leaf in NEIGHBOR:
        return NEIGHBOR[leaf]
    if leaf == "route-map":
        return AROUND.get(names[-2])
    return None


def _strict(path):
    top = path[0] if path else ""
    return top in ("vrf", "bgp", "router", "services")


def walk(doc):
    "Each leaf of doc with its path of plain names and list positions."

    def inside(node, path, around):
        if isinstance(node, dict):
            for key, value in node.items():
                yield from inside(value, path + (plain(key),), around + (node,))
        elif isinstance(node, list):
            for at, value in enumerate(node):
                yield from inside(value, path + (at,), around)
        else:
            yield path, node, around

    yield from inside(doc, (), ())


def section_uses(doc, lines):
    """The uses of the section doc, whose lines are those of lines_of(),
    and the paths that name a policy in a way nobody here knows."""
    uses, unknown = [], []
    for path, value, around in walk(doc):
        names = [p for p in path if isinstance(p, str)]
        if not names or names[0] in ("lib", "bgp-policy"):
            continue
        leaf = names[-1]
        line = lines.get(path, 0)
        if leaf == "all-protocols" or (
            leaf.endswith("route-map") and leaf != "set-only-route-map"
        ):
            place = _place(path)
            if place is None:
                unknown.append((line, "/".join(names)))
                continue
            peer = None
            if any(n in names for n in NEIGHBORS):
                peer = neighbor_says(path, around, external)
            family = _family(path) or _table_family(around)
            uses.append(Use("route-map", value, place, family, line, path, peer))
            if place == "import-policy":
                uses[-1].session = neighbor_says(path, around, session)
        elif leaf in ("import-prefix-list", "export-prefix-list"):
            uses.append(Use("prefix-list", value, leaf, _family(path), line, path))
    return uses, unknown


def leaks(doc):
    """Whether routes of one table are copied into another one, where a
    copy stands as a route of this router."""
    words = {"vpn-leaking", "l3vpn", "l2vpn-evpn", "ipv4-vpn", "ipv6-vpn"}
    return any(words & set(path) for path, _, _ in walk(doc))


def session(bgp, entry):
    """The version of the addresses of the session of a neighbor entry, or
    None: that of an interface is found while it runs."""
    try:
        return ipaddress.ip_address(entry["address"]).version
    except (KeyError, ValueError):
        return None


def neighbor_says(path, around, says):
    """What says(instance, entry) gives for the neighbors at path, or None
    where it is not the same for all of them."""
    names = [p for p in path if isinstance(p, str)]
    kind = next(n for n in names if n in NEIGHBORS)
    bgp = None
    for node in around:
        keys = {plain(k) for k in node}
        if kind in keys and "autonomous-system" in keys:
            bgp = {plain(k): v for k, v in node.items()}
    if bgp is None:
        return None
    if kind in ("neighbor", "interface-neighbor"):
        return says(bgp, bgp[kind][path[path.index(kind) + 1]])
    members = bgp.get("neighbor", []) + bgp.get("interface-neighbor", [])
    if kind == "group":
        name = bgp[kind][path[path.index(kind) + 1]]["name"]
        members = [m for m in members if m.get("group") == name]
    found = {says(bgp, m) for m in members}
    return found.pop() if len(found) == 1 else None


def external(bgp, entry):
    "Whether the neighbor entry of the instance bgp is external, or None."
    layers = [entry]
    for group in bgp.get("group", []):
        if group.get("name") == entry.get("group"):
            layers.append(group)
    layers.append(bgp.get("neighbor-defaults", {}))
    if "confederation" in bgp or any("local-as" in layer for layer in layers):
        return None
    for layer in layers:
        remote = layer.get("remote-as")
        if remote is not None:
            if remote in ("external", "internal"):
                return remote == "external"
            if isinstance(remote, int) or str(remote).isdigit():
                return int(remote) != int(bgp["autonomous-system"])
            return None
    return None


_NAME = r"(?P<name>\S+)"
# (the line above that opens the block, or None for any; the line; the
# kind it names; the daemon; the family of the lists)
CLASSIC = [
    (
        r"router ospf\b",
        r"(redistribute|default-information) .*route-map " + _NAME + r"( .*)?",
        "route-map",
        "OSPF",
        IPV4,
    ),
    (
        r"router ospf6",
        r"(redistribute|default-information) .*route-map " + _NAME + r"( .*)?",
        "route-map",
        "OSPF6",
        IPV6,
    ),
    (
        r"router (isis|openfabric)",
        r"(redistribute|default-information) .*route-map " + _NAME + r"( .*)?",
        "route-map",
        "ISIS",
        None,
    ),
    (r"router pim$", r"join-filter route-map " + _NAME, "route-map", "PIM", IPV4),
    (r"router pim6", r"join-filter route-map " + _NAME, "route-map", "PIM", IPV6),
    (r"interface", r"ip igmp (proxy )?route-map " + _NAME, "route-map", "PIM", IPV4),
    (r"interface", r"ipv6 mld (proxy )?route-map " + _NAME, "route-map", "PIM", IPV6),
    (
        r"router ospf\b",
        r"area \S+ filter-list prefix " + _NAME + r" (in|out)",
        "prefix-list",
        "area",
        IPV4,
    ),
    (
        r"router ospf6",
        r"area \S+ filter-list prefix " + _NAME + r" (in|out)",
        "prefix-list",
        "area",
        IPV6,
    ),
    (
        r"interface",
        r"ip ospf neighbor-filter " + _NAME + r"( \S+)?",
        "prefix-list",
        "neighbor",
        IPV4,
    ),
    (
        r"interface",
        r"ipv6 ospf6 advertise prefix-list " + _NAME,
        "prefix-list",
        "advertise",
        IPV6,
    ),
    (
        r"router (isis|openfabric)",
        r"fast-reroute remote-lfa prefix-list " + _NAME + r"( .*)?",
        "prefix-list",
        "lfa",
        IPV4,
    ),
    (r"router pim$", r"rp \S+ prefix-list " + _NAME, "prefix-list", "rp", IPV4),
    (r"router pim6", r"rp \S+ prefix-list " + _NAME, "prefix-list", "rp", IPV6),
    (None, r"ip pim rp \S+ prefix-list " + _NAME, "prefix-list", "rp", IPV4),
    (None, r"ipv6 pim rp \S+ prefix-list " + _NAME, "prefix-list", "rp", IPV6),
    (
        r"router pim$",
        r"autorp announce \S+ prefix-list " + _NAME + r"( .*)?",
        "prefix-list",
        "candidate",
        IPV4,
    ),
    (
        r"router pim$",
        r"((ssm|dm) prefix-list|register-accept-list|spt-switchover infinity-and-beyond prefix-list) "
        + _NAME,
        "prefix-list",
        "pim",
        IPV4,
    ),
    (
        r"router pim6",
        r"((ssm|dm) prefix-list|register-accept-list|spt-switchover infinity-and-beyond prefix-list|embedded-rp group-list) "
        + _NAME,
        "prefix-list",
        "pim",
        IPV6,
    ),
    (
        r"interface",
        r"ip (pim allow-rp rp-list|multicast boundary oil|pim allowed-neighbors prefix-list) "
        + _NAME,
        "prefix-list",
        "pim",
        IPV4,
    ),
    (
        r"interface",
        r"ipv6 (pim allow-rp rp-list|multicast boundary oil|pim allowed-neighbors prefix-list) "
        + _NAME,
        "prefix-list",
        "pim",
        IPV6,
    ),
]

# lines whose word is the name of something else: an access list, which
# stays as it is, or no policy at all
OTHER = re.compile(
    r"nexthop-group \S+|hostname \S+|interface \S+( vrf \S+)?|description .*|"
    r"vrf \S+|(ip igmp|ipv6 mld) access-list \S+|area \S+ (import|export)-list \S+|"
    r"distribute-list \S+ .*|label local (advertise|allocate) for \S+|"
    r"label remote accept (for|from) \S+|msdp peer \S+ sa-filter \S+ (in|out)|"
    r"access-class \S+|ipv6 access-class \S+|ip multicast boundary \S+"
)

CLASSIC_BGP = re.compile(
    r"neighbor \S+ .*|network .*|aggregate-address .*|route-map vpn .*|sid .*|"
    r"redistribute (?!ipv[46] ).*|table-map .*|distance .*|bgp .*"
)


def classic_uses(head, names):
    """The uses of the classic lines of head, and the lines that hold one
    of names, by kind, in a form nobody here knows: (uses, unknown)."""
    uses, unknown = [], []
    block = ""
    everything = set().union(*names.values()) if names else set()
    for lineno, raw in enumerate(head.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "!#":
            continue
        if not raw[0].isspace():
            block = line
        found = False
        for around, form, kind, place, family in CLASSIC:
            if around is not None and (
                not re.match(around, block) or not raw[0].isspace()
            ):
                continue
            m = re.fullmatch(form, line)
            if m is None:
                continue
            found = True
            fam = family and family + "-unicast"
            uses.append(Use(kind, m["name"], place, fam, lineno))
            uses[-1].span = (raw.index(line) + m.start("name"), len(m["name"]))
            break
        if found or OTHER.fullmatch(line):
            continue
        if everything & set(line.split()[1:]):
            unknown.append((lineno, line))
    return uses, unknown


def sites(use, head):
    """The places of use by the names of the check at the commit: (place,
    family) each, two where a line of IS-IS is for both families. head: the
    text that a classic use stands in."""
    if use.place == "PIM":
        return [("multicast-filter", use.family.replace("unicast", "multicast"))]
    if use.place not in IGP:
        return [(use.place, use.family)]
    line = head.splitlines()[use.line - 1]
    place = use.place.lower() + "-redistribute"
    if use.place == "OSPF" and "default-information" in line:
        place = "ospf-default-originate"
    families = [use.family] if use.family else ["ipv4-unicast", "ipv6-unicast"]
    if not use.family and ("ipv4" in line) != ("ipv6" in line):
        families = families[:1] if "ipv4" in line else families[1:]
    return [(place, family) for family in families]


@functools.lru_cache()
def refused_leaves(path=oldformat.PLACES):
    """{(place, family): the leaves of an entry that it refuses}, and
    {leaf} of all, out of the table the check at the commit is held to."""
    places, out, known = [], {}, set()
    with open(path, encoding="utf-8") as f:
        for raw in f:
            words = raw.split()
            if not words or words[0].startswith("#"):
                continue
            if words[0] == "place":
                places.append((words[1], words[2:]))
                for family in words[2:]:
                    out[(words[1], family)] = set()
                continue
            known.add(words[0])
            for (place, families), cells in zip(places, words[1:]):
                for family, cell in zip(families, cells):
                    if cell == "x":
                        out[(place, family)].add(words[0])
    return out, known


def rebind(doc, renamed, moved):
    """The section doc with every binding in its new form. renamed gives the
    new name of a prefix list by (family, name), moved that of the policy of a
    binding by its path."""

    def inside(node, path):
        if isinstance(node, list):
            return [inside(v, path + (at,)) for at, v in enumerate(node)]
        if not isinstance(node, dict):
            return node
        out = {}
        for key, value in node.items():
            here = path + (plain(key),)
            leaf = plain(key)
            if leaf == "all-protocols" or leaf.endswith("route-map"):
                new = policyforms.new_name(key)
                value = moved.get(here, value)
                if leaf != "set-only-route-map" and _strict(here):
                    value = [value]
                out[new] = value
            elif leaf in ("import-prefix-list", "export-prefix-list"):
                family = (_family(here) or "").split("-")[0]
                out[key] = renamed.get((family, value), value)
            else:
                out[key] = inside(value, here)
        return out

    return inside(doc, ())


def keep_reflected(doc):
    """Write apply-outbound-set-actions false where it is unset and a
    route-map is bound at the export: unset is true from now on. The paths of
    the instances it was written in. doc is the one before rebind(): with an
    export policy unset was true already."""
    done = []

    def names_export(node):
        return any(
            p[-1] == "export-route-map"
            for p, _, _ in walk(node)
            if any(n in p for n in NEIGHBORS)
        )

    def inside(node, path):
        if isinstance(node, list):
            for value in node:
                inside(value, path)
            return
        if not isinstance(node, dict):
            return
        if "autonomous-system" in {plain(k) for k in node} and names_export(node):
            key = next(
                (k for k in node if plain(k) == "route-reflection"), "route-reflection"
            )
            held = node.setdefault(key, {})
            if "apply-outbound-set-actions" not in {plain(k) for k in held}:
                held["apply-outbound-set-actions"] = False
                done.append("/".join(path))
        for key, value in node.items():
            inside(value, path + (plain(key),))

    inside(doc, ())
    return done


def section_lines(body, lineno):
    "lines_of() for the section body behind the divider on line lineno."
    try:
        json.loads(body)
    except ValueError:
        return {}
    return lines_of(body, lineno + 1)
