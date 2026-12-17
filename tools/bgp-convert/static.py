# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Classic static routes as frr-static's model data (yang/frr-static.yang).

The lines "ip route", "ipv6 route" and "ip mroute", at the top level of a
file or in a vrf block, leave the text and come back as the static-routes
of the l3vpn of their VRF in the YANG section at the end of the file:

- A route goes into the l3vpn of its VRF (its vrf option or block, the
  default VRF without): the l3vpn whose vrf, else whose name, is the VRF.
  A missing l3vpn is made with the VRF's name, and with vrf where the name
  is longer than an l3vpn name may be without it.
- Next hops of one prefix are one route: a gateway, a gateway with its
  interface (gateway-on-interface), an interface, or the blackhole
  ("blackhole" and "Null0" drop silently, "reject" answers).
- A mask becomes a prefix length, host bits go. "table N" puts the route
  into table N, "from" into the source-specific routes (a source
  prefix of length 0 is the plain route), "ip mroute" into
  the multicast routes.
- nexthop-vrf names the l3vpn of that VRF (made where missing), unless it
  is the route's own VRF. distance, metric, tag, weight, label, color,
  onlink, segments with their encapsulation and bfd with its multi-hop,
  source and profile become the next hop's settings. A BFD source of
  0.0.0.0 or :: is no source.

frr-static and the classic routes do not share a VRF: a VRF with a line
that cannot be converted keeps all its route lines, each listed with its
reason. Static SIDs and the rest of the file stay as they are.
"""

import ipaddress
import re

import classic
import conffile
import model

TOP = "frr-static:static-routes"
SERVICES = "frr-services:services"
BFD_TOP = "frr-bfd:bfd"
DEFAULT_VRF = model.DEFAULT_L3VPN
DIVIDER = classic.DIVIDER
NOTE = "!\n! Static routes are in the tree below.\n!\n"
# the longest VRF name an l3vpn name may give without vrf
IFNAMSIZ = 15
# Keywords written short in route lines (see classic.SHORT_KEYWORDS).
SHORT_KEYWORDS = [([], "ipv", "ipv6")]

INVALID = "an IPv6 destination without its prefix length under ip route"
NOT_READ = "a route line the converter does not read"
NO_PROFILE = "a BFD profile the file does not define"
MULTIHOP_ONLINK = "a multi-hop BFD session over an onlink gateway"
MULTIHOP_LINK_LOCAL = "a multi-hop BFD session to a link-local gateway"
SOURCE_FAMILY = "a BFD source of the other address family"
LINK_LOCAL = "a link-local gateway without its interface"
TABLE_VRF = "a kernel table outside the default VRF"
BLACKHOLE_LABEL = "a blackhole with labels"
LABEL = "a label stack frr-static does not take"
SEGMENT_TWICE = "a segment list that repeats a segment"
IFNAME = "an interface name frr-services does not take"
COLOR = "a color on a next hop that is no gateway"
BLACKHOLE_MIXED = "a blackhole and a next hop that forwards share distance and metric"
TWICE = "a next hop given twice in one route"
VRF_KEPT = "another route line of its VRF is kept"
SECTION_HAS_STATIC = "the YANG section holds static routes already"

LISTS = ("route", "table", "source-specific-route", "multicast-route")
ENCAP = {"H_Encaps": "h-encaps", "H_Encaps_Red": "h-encaps-red"}
IFNAME_CHARS = re.compile(r"[!-.0-9;-~]+$")
VRF_BLOCK = re.compile(r"vrf (\S+)$")
ROUTE_LINE = re.compile(r"(ip route|ipv6 route|ip mroute) ")


class Refused(Exception):
    "A line that is not converted, with the reason."


def _address(word):
    try:
        return ipaddress.ip_address(word)
    except ValueError:
        return None


def _link_local(addr):
    return addr.version == 6 and addr.is_link_local


def _is_ipv6_prefix(word):
    "word is an IPv6 prefix with its length."
    if "/" not in word:
        return False
    try:
        return ipaddress.ip_network(word, strict=False).version == 6
    except ValueError:
        return False


def _prefix(word, version):
    try:
        net = ipaddress.ip_network(word, strict=False)
    except ValueError:
        raise Refused(NOT_READ)
    if net.version != version:
        raise Refused(INVALID if version == 4 else NOT_READ)
    return str(net)


def _number(words, low, high):
    if not words or not words[0].isdigit():
        raise Refused(NOT_READ)
    value = int(words.pop(0))
    if not low <= value <= high:
        raise Refused(NOT_READ)
    return value


def _ifname(word):
    if len(word) > IFNAMSIZ or not IFNAME_CHARS.match(word) or word in (".", ".."):
        raise Refused(IFNAME)
    return word


def _labels(word):
    out = []
    for part in word.split("/"):
        if not part.isdigit() or not 16 <= int(part) <= 1048575:
            raise Refused(LABEL)
        out.append(int(part))
    if len(out) > 16 or len(set(out)) != len(out):
        raise Refused(LABEL)
    return out


def _segments(word):
    out = []
    for part in word.split("/"):
        addr = _address(part)
        if addr is None or addr.version != 6:
            raise Refused(NOT_READ)
        out.append(str(addr))
    if len(out) > 16:
        raise Refused(NOT_READ)
    if len(set(out)) != len(out):
        raise Refused(SEGMENT_TWICE)
    return out


class Hop:
    """One route line read: where its route goes, its next hop's kind, key
    and settings."""

    def __init__(self, lineno, line, vrf):
        self.lineno = lineno
        self.line = line
        self.vrf = vrf
        self.lst = "route"
        self.table = None
        self.prefix = None
        self.source = None
        self.kind = None
        self.key = {}
        self.settings = {}
        self.nexthop_vrf = None
        self.bfd = None
        self.reason = None
        self.superseded = False

    @property
    def route_key(self):
        return (self.vrf, self.lst, self.table, self.prefix, self.source)

    @property
    def nh_key(self):
        return (self.kind,) + tuple(sorted(self.key.items()))

    @property
    def leak_vrf(self):
        "The VRF of the next hop."
        return self.nexthop_vrf or self.vrf


def _options(words, mroute):
    "The options of a route line into hop."
    opts = {}
    while words:
        word = words.pop(0)
        if word.isdigit():
            words.insert(0, word)
            opts["distance"] = _number(words, 1, 255)
        elif word == "metric":
            opts["metric"] = _number(words, 0, 4294967295)
        elif word == "bfd":
            bfd = {}
            while words and words[0] in ("multi-hop", "source", "profile"):
                sub = words.pop(0)
                if sub == "multi-hop":
                    bfd["multi-hop"] = True
                elif not words:
                    raise Refused(NOT_READ)
                elif sub == "source":
                    addr = _address(words.pop(0))
                    if addr is None:
                        raise Refused(NOT_READ)
                    # 0.0.0.0 and :: are no source: bfdd picks one
                    if not addr.is_unspecified:
                        bfd["source-address"] = addr
                else:
                    bfd["profile"] = words.pop(0)
            opts["bfd"] = bfd
        elif mroute:
            raise Refused(NOT_READ)
        elif word == "tag":
            opts["tag"] = _number(words, 1, 4294967295)
        elif word == "weight":
            opts["weight"] = _number(words, 1, 65535)
        elif word == "color":
            opts["color"] = _number(words, 1, 4294967295)
        elif word == "table":
            opts["table"] = _number(words, 1, 4294967295)
        elif word == "onlink":
            opts["onlink"] = True
        elif word in ("vrf", "nexthop-vrf", "label", "segments") and words:
            value = words.pop(0)
            if word == "label":
                value = _labels(value)
            elif word == "segments":
                value = {"segment": _segments(value)}
                if words[:1] == ["encap-behavior"] and len(words) > 1:
                    words.pop(0)
                    if words[0] not in ENCAP:
                        raise Refused(NOT_READ)
                    value["encap-behavior"] = ENCAP[words.pop(0)]
                if words[:1] == ["encap-source"] and len(words) > 1:
                    words.pop(0)
                    addr = _address(words.pop(0))
                    if addr is None or addr.version != 6:
                        raise Refused(NOT_READ)
                    value["encap-source"] = str(addr)
            opts[word] = value
        else:
            raise Refused(NOT_READ)
    return opts


def _vrf_of_words(words, block_vrf):
    "The VRF a line names, read without parsing it whole."
    for i, word in enumerate(words[:-1]):
        if word == "vrf":
            return words[i + 1]
    return block_vrf or DEFAULT_VRF


def parse(lineno, line, block_vrf=None):
    "A route line as a Hop; Refused with the reason for one not converted."
    words = classic.full_keywords(line.split(), SHORT_KEYWORDS)
    hop = Hop(lineno, line, _vrf_of_words(words, block_vrf))
    cmd = " ".join(words[:2])
    words = words[2:]
    if cmd == "ip route" and words and _is_ipv6_prefix(words[0]):
        # the CLI takes "ip" as an abbreviation of "ipv6": only the ipv6
        # route command reads the line
        cmd = "ipv6 route"
    version = 6 if cmd == "ipv6 route" else 4
    hop.lst = "multicast-route" if cmd == "ip mroute" else "route"
    if not words:
        raise Refused(NOT_READ)
    if (
        cmd == "ip route"
        and len(words) > 1
        and "/" not in words[0]
        and _address(words[0])
        and _address(words[1])
        and _address(words[1]).version == 4
        and _address(words[0]).version == 4
    ):
        try:
            mask = ipaddress.ip_network("0.0.0.0/" + words[1]).prefixlen
        except ValueError:
            raise Refused(NOT_READ)
        hop.prefix = _prefix("%s/%d" % (words[0], mask), 4)
        words = words[2:]
    else:
        if "/" not in words[0]:
            addr = _address(words[0])
            raise Refused(
                INVALID
                if cmd == "ip route" and addr and addr.version == 6
                else NOT_READ
            )
        hop.prefix = _prefix(words.pop(0), version)
    if cmd == "ipv6 route" and words[:1] == ["from"]:
        words.pop(0)
        if not words or "/" not in words[0]:
            raise Refused(NOT_READ)
        source = _prefix(words.pop(0), 6)
        # a source prefix of length 0 matches every source: classic zebra
        # ran such a route as the plain route of its prefix
        if not source.endswith("/0"):
            hop.source = source
            hop.lst = "source-specific-route"
    if not words:
        raise Refused(NOT_READ)
    first = words.pop(0)
    gate = _address(first)
    ifname = None
    flag = None
    if gate is None:
        if first.lower() == "null0" or (
            cmd != "ip mroute" and first in ("blackhole", "reject")
        ):
            flag = first
        else:
            ifname = first
    elif cmd != "ip mroute" and words and words[0] != "vrf" and _is_ifname(words[0]):
        ifname = words.pop(0)
        if ifname.lower() == "null0":
            raise Refused(NOT_READ)
    if gate is not None and version == 6 and gate.version != 6:
        raise Refused(NOT_READ)
    if cmd == "ip mroute" and gate is not None and gate.version != 4:
        raise Refused(NOT_READ)
    opts = _options(words, cmd == "ip mroute")
    if block_vrf and "vrf" in opts:
        raise Refused(NOT_READ)
    _build(hop, gate, ifname, flag, opts)
    return hop


# the words of options: a word after a gateway that is none is its interface
OPTION_WORDS = {
    "tag",
    "metric",
    "vrf",
    "label",
    "table",
    "nexthop-vrf",
    "weight",
    "onlink",
    "color",
    "bfd",
    "segments",
}


def _is_ifname(word):
    return word not in OPTION_WORDS and not word.isdigit()


def _build(hop, gate, ifname, flag, opts):
    if "table" in opts:
        if hop.vrf != DEFAULT_VRF:
            raise Refused(TABLE_VRF)
        if hop.lst != "route":
            raise Refused(NOT_READ)
        hop.lst = "table"
        hop.table = opts["table"]
    settings = {}
    for name in ("distance", "metric", "tag"):
        if name in opts:
            settings[name] = opts[name]
    if flag is not None:
        hop.kind = "blackhole"
        if "label" in opts:
            raise Refused(BLACKHOLE_LABEL)
        for name in ("nexthop-vrf", "weight", "onlink", "color", "bfd", "segments"):
            if name in opts:
                raise Refused(NOT_READ)
        if flag == "reject":
            hop.key = {"action": "reject"}
        hop.settings = settings
        return
    if opts.get("nexthop-vrf", hop.vrf) != hop.vrf:
        hop.nexthop_vrf = opts["nexthop-vrf"]
    if "weight" in opts:
        settings["weight"] = opts["weight"]
    if "label" in opts:
        settings["label"] = opts["label"]
    if "segments" in opts:
        settings["srv6"] = opts["segments"]
    if gate is None:
        hop.kind = "interface"
        hop.key = {"name": _ifname(ifname)}
        for name in ("color", "bfd", "onlink"):
            if name in opts:
                raise Refused(COLOR if name == "color" else NOT_READ)
        hop.settings = settings
        return
    if "color" in opts:
        settings["color"] = opts["color"]
    bfd = opts.get("bfd")
    if bfd is not None:
        source = bfd.get("source-address")
        if source is not None and source.version != gate.version:
            raise Refused(SOURCE_FAMILY)
        if bfd.get("multi-hop") and opts.get("onlink"):
            raise Refused(MULTIHOP_ONLINK)
        if bfd.get("multi-hop") and _link_local(gate):
            raise Refused(MULTIHOP_LINK_LOCAL)
        hop.bfd = dict(bfd)
        out = {}
        for name in ("profile", "multi-hop", "source-address"):
            if name in bfd:
                out[name] = str(bfd[name]) if name == "source-address" else bfd[name]
        settings["bfd"] = out
    if ifname is None:
        if _link_local(gate):
            raise Refused(LINK_LOCAL)
        if "onlink" in opts:
            raise Refused(NOT_READ)
        hop.kind = "gateway"
        hop.key = {"address": str(gate)}
    else:
        hop.kind = "gateway-on-interface"
        hop.key = {"address": str(gate), "interface": _ifname(ifname)}
        if opts.get("onlink"):
            hop.key["onlink"] = True
    hop.settings = settings
    hop.gate = gate
    hop.ifname = ifname


class Result:
    """A file read: the next hops read, the lines kept classic with their
    reason, the VRFs that keep their routes, and the refusals of the
    whole file. A refused file is not converted."""

    def __init__(self):
        self.hops = []
        self.kept = []
        self.kept_vrfs = set()
        self.refusals = []
        self.section = None
        self.profiles = set()

    @property
    def taken(self):
        "The line numbers that leave the text."
        return {h.lineno for h in self.hops if h.vrf not in self.kept_vrfs}

    @property
    def converts(self):
        return bool(self.taken) and not self.refusals


def _full(line):
    "line, stripped, with the short keywords the CLI reads written out."
    words = line.split()
    no = words[:1] == ["no"]
    return " ".join(words[:no] + classic.full_keywords(words[no:], SHORT_KEYWORDS))


def _route_lines(head):
    "[(line number, line, the VRF of its block or None)] of the route lines."
    out = []
    block = None
    for lineno, raw in enumerate(head.splitlines(), 1):
        line = _full(raw)
        if not raw[:1].isspace():
            m = VRF_BLOCK.match(line)
            block = m.group(1) if m else None
            if not ROUTE_LINE.match(line):
                continue
            out.append((lineno, line, None))
        elif block is not None and ROUTE_LINE.match(line):
            out.append((lineno, line, block))
    return out


def _profiles(section):
    tree = (section or {}).get(BFD_TOP, {})
    return {p.get("name") for p in tree.get("profile", []) if isinstance(p, dict)}


def read(text):
    "The route lines of a file's text, read (convert_text() writes them)."
    res = Result()
    head, body, divider = conffile.split_text(text)
    if body is not None:
        try:
            res.section = classic.section_data(body, divider)
        except classic.SectionError:
            res.refusals.append((divider, DIVIDER, classic.SECTION_NOT_JSON))
            res.section = {}
        for entry in res.section.get(SERVICES, {}).get("l3vpn", []):
            if TOP in entry:
                res.refusals.append((divider, DIVIDER, SECTION_HAS_STATIC))
                break
    res.profiles = _profiles(res.section)
    for lineno, line, block in _route_lines(head):
        try:
            hop = parse(lineno, line, block)
            profile = (hop.bfd or {}).get("profile")
            if profile is not None and profile not in res.profiles:
                hop.reason = NO_PROFILE
        except Refused as err:
            words = line.split()
            hop = Hop(lineno, line, _vrf_of_words(words, block))
            hop.reason = str(err)
        res.hops.append(hop)
    _routes_check(res.hops)
    for hop in res.hops:
        if hop.reason:
            res.kept_vrfs.add(hop.vrf)
    for hop in res.hops:
        if hop.vrf in res.kept_vrfs:
            res.kept.append((hop.lineno, hop.line, hop.reason or VRF_KEPT))
    return res


def _routes_check(hops):
    """Reasons of the routes whose next hops frr-static refuses together.
    A next hop given again replaces the distance, metric and tag of the
    one before, as the classic command does (a blackhole all of it): the
    earlier line is superseded."""
    routes = {}
    for hop in hops:
        if not hop.reason:
            routes.setdefault(hop.route_key, []).append(hop)
    for members in routes.values():
        reason = None
        seen = {}
        for hop in members:
            key = hop.nh_key if hop.kind != "blackhole" else ("blackhole",)
            old = seen.get(key)
            if old is not None:
                if hop.kind != "blackhole" and _without_path(old) != _without_path(hop):
                    reason = TWICE
                old.superseded = True
            seen[key] = hop
        live = [h for h in members if not h.superseded]
        forwarding = {_path(h) for h in live if h.kind != "blackhole"}
        for h in live:
            if h.kind == "blackhole" and _path(h) in forwarding:
                reason = reason or BLACKHOLE_MIXED
        if reason:
            for hop in members:
                hop.reason = reason
                hop.superseded = False


def _path(hop):
    "The ECMP set of a next hop: its distance and metric."
    return (hop.settings.get("distance", 1), hop.settings.get("metric", 0))


def _without_path(hop):
    "A next hop's settings without distance, metric and tag."
    return {
        k: v for k, v in hop.settings.items() if k not in ("distance", "metric", "tag")
    }, hop.nexthop_vrf


def _l3vpn(l3vpns, vrf):
    "The l3vpn of the VRF in l3vpns, made with the VRF's name where missing."
    for entry in l3vpns:
        if model.l3vpn_vrf(entry) == vrf:
            return entry
    entry = {"name": vrf}
    if len(vrf) > IFNAMSIZ:
        entry["vrf"] = vrf
    if vrf == DEFAULT_VRF:
        l3vpns.insert(0, entry)
    else:
        l3vpns.append(entry)
    return entry


def _next_hop(hop, l3vpns):
    "The model data of a next hop, its leaves in the schema's order."
    if hop.kind == "blackhole":
        out = dict(hop.key)
        out.update(hop.settings)
        return out
    out = dict(hop.key)
    for name in ("distance", "metric", "tag"):
        if name in hop.settings:
            out[name] = hop.settings[name]
    if hop.nexthop_vrf is not None:
        out["l3vpn"] = _l3vpn(l3vpns, hop.nexthop_vrf)["name"]
    for name in ("weight", "label", "srv6", "color", "bfd"):
        if name in hop.settings:
            out[name] = hop.settings[name]
    return out


def document(res, section):
    "section with the routes of res: the l3vpns of their VRFs made where missing."
    doc = dict(section or {})
    l3vpns = doc.setdefault(SERVICES, {}).setdefault("l3vpn", [])
    trees = {}
    for hop in res.hops:
        if hop.vrf in res.kept_vrfs or hop.superseded:
            continue
        entry = _l3vpn(l3vpns, hop.vrf)
        tree = trees.setdefault(hop.vrf, {})
        trees[hop.vrf]["entry"] = entry
        if hop.lst == "table":
            tables = tree.setdefault("table", [])
            for table in tables:
                if table["id"] == hop.table:
                    break
            else:
                table = {"id": hop.table, "route": []}
                tables.append(table)
            routes = table["route"]
        else:
            routes = tree.setdefault(hop.lst, [])
        for route in routes:
            if (
                route["prefix"] == hop.prefix
                and route.get("source-prefix") == hop.source
            ):
                break
        else:
            route = {"prefix": hop.prefix}
            if hop.source is not None:
                route["source-prefix"] = hop.source
            routes.append(route)
        nh = _next_hop(hop, l3vpns)
        if hop.kind == "blackhole":
            route["blackhole"] = nh
        else:
            hops = route.setdefault(hop.kind, [])
            if nh not in hops:
                hops.append(nh)
    for tree in trees.values():
        entry = tree.pop("entry")
        entry[TOP] = {lst: tree[lst] for lst in LISTS if lst in tree}
        for route_list in entry[TOP].values():
            for item in route_list:
                for route in item.get("route", [item]):
                    _order(route)
    return doc


def _order(route):
    "A route's members in the schema's order."
    keys = [
        "prefix",
        "source-prefix",
        "blackhole",
        "gateway",
        "gateway-on-interface",
        "interface",
    ]
    items = {k: route.pop(k) for k in keys if k in route}
    route.update(items)


def _kept(lines, taken):
    """The lines not taken, the others as they are. A "!" line at the top
    level goes where lines taken lay between it and the "!" kept before."""
    out = []
    removed = False
    for n, raw in enumerate(lines, 1):
        if n in taken:
            removed = True
            continue
        if raw.rstrip("\n") == "!" and removed and out and out[-1].rstrip("\n") == "!":
            removed = False
            continue
        if raw.strip():
            removed = False
        out.append(raw)
    return out


def convert_text(text):
    """A file converted: (the new text or None, Result). None where the file
    has nothing to convert or is refused."""
    res = read(text)
    if not res.converts:
        return None, res
    lines = text.splitlines(True)
    head, body, divider = conffile.split_text(text)
    doc = document(res, res.section)
    if body is None:
        kept = _kept(lines, res.taken)
        while kept and not kept[-1].strip():
            kept.pop()
        kept_text = "".join(kept)
        if kept_text and not kept_text.endswith("\n"):
            kept_text += "\n"
        note = NOTE[2:] if kept_text.endswith("!\n") else NOTE
        return kept_text + note + DIVIDER + "\n" + model.dumps(doc) + "\n", res
    kept = _kept(lines[: divider - 1], res.taken)
    return "".join(kept) + lines[divider - 1] + model.dumps(doc) + "\n", res


def _session(hop):
    """The BFD tuple of a monitored next hop, as staticd keys its
    registration: (family, multi-hop, peer, VRF), then the local address and
    the interface, None for unset (it matches any). A multi-hop session has
    no interface."""
    mhop = bool(hop.bfd.get("multi-hop"))
    return (
        (hop.gate.version, mhop, hop.gate, hop.leak_vrf),
        hop.bfd.get("source-address"),
        None if mhop else hop.ifname,
    )


def bfd_conflicts(res):
    """The pairs of monitored next hops, also those of lines kept classic,
    that frr-static refuses side by side: tuples that bfdd can find as one
    session without being one tuple (one with and one without interface or
    source), whatever their settings, and one tuple with two profiles."""
    hops = [h for h in res.hops if h.bfd is not None]
    out = []
    for i, a in enumerate(hops):
        sa = _session(a)
        for b in hops[i + 1 :]:
            sb = _session(b)
            if sa[0] != sb[0]:
                continue
            if sa[1] is not None and sb[1] is not None and sa[1] != sb[1]:
                continue
            if sa[2] is not None and sb[2] is not None and sa[2] != sb[2]:
                continue
            if sa != sb or a.bfd.get("profile") != b.bfd.get("profile"):
                out.append((a, b))
    return out


def _route_list(tree, hop, make):
    "The list of routes hop's route goes into, None where it is missing."
    if hop.lst != "table":
        if make:
            return tree.setdefault(hop.lst, [])
        return tree.get(hop.lst)
    tables = tree.setdefault("table", []) if make else tree.get("table", [])
    for table in tables:
        if table["id"] == hop.table:
            return table["route"]
    if not make:
        return None
    table = {"id": hop.table, "route": []}
    tables.append(table)
    return table["route"]


def _same_next_hop(hop, nh):
    "nh, the model data of a next hop of hop's kind, is hop's next hop."
    return all(nh.get(k) == v for k, v in hop.key.items() if k != "onlink")


def _drop_empty(tree):
    "tree without the routes and tables that are left empty."
    for table in tree.get("table", []):
        _drop_empty(table)
    if "table" in tree:
        tree["table"] = [t for t in tree["table"] if t.get("route")]
    for lst in LISTS:
        if lst in tree and not tree[lst]:
            del tree[lst]


def apply_line(services, line):
    """services, the content of frr-services:services, changed by one
    classic route line as the classic command changes its routes: a line
    adds its next hop, or replaces the one it names again, a "no" line
    removes the next hop it names. A route without next hops goes, an
    l3vpn without routes loses its static-routes. Refused for a line
    frr-static cannot take."""
    words = line.split()
    delete = words[:1] == ["no"]
    if delete:
        words = words[1:]
    hop = parse(0, " ".join(words))
    l3vpns = services.setdefault("l3vpn", [])
    if delete:
        entry = next((e for e in l3vpns if model.l3vpn_vrf(e) == hop.vrf), None)
        if entry is None or TOP not in entry:
            return services
    else:
        entry = _l3vpn(l3vpns, hop.vrf)
    tree = entry.setdefault(TOP, {})
    routes = _route_list(tree, hop, not delete)
    route = None
    for item in routes or []:
        if item["prefix"] == hop.prefix and item.get("source-prefix") == hop.source:
            route = item
    if delete:
        if route is not None:
            if hop.kind == "blackhole":
                # the classic command removes only a blackhole of the
                # action the line names
                action = route.get("blackhole", {}).get("action")
                if action == hop.key.get("action"):
                    route.pop("blackhole", None)
            else:
                nhs = [n for n in route.get(hop.kind, []) if not _same_next_hop(hop, n)]
                if nhs:
                    route[hop.kind] = nhs
                else:
                    route.pop(hop.kind, None)
            if not set(route) - {"prefix", "source-prefix"}:
                routes.remove(route)
    else:
        if route is None:
            route = {"prefix": hop.prefix}
            if hop.source is not None:
                route["source-prefix"] = hop.source
            routes.append(route)
        nh = _next_hop(hop, l3vpns)
        if hop.kind == "blackhole":
            route["blackhole"] = nh
        else:
            nhs = route.setdefault(hop.kind, [])
            for i, old in enumerate(nhs):
                if _same_next_hop(hop, old):
                    nhs[i] = nh
                    break
            else:
                nhs.append(nh)
        _order(route)
    _drop_empty(tree)
    if not tree:
        del entry[TOP]
    return services


# lines that open another block than a vrf's
OPENERS = ("router ", "interface ", "route-map ", "segment-routing", "mpls ", "bfd")
CONFIG_MODE = re.compile(r"(conf|configure)( t| terminal)?$|c t$")
VTY_ROUTE = re.compile(r"(no )?(ip route|ipv6 route|ip mroute) (\S+)")


def _route_command(line):
    "line is a classic static route command (with its no form)."
    m = VTY_ROUTE.match(_full(line))
    if not m:
        return False
    # pimd's ip mroute of an interface names the interface first
    return m.group(2) != "ip mroute" or "/" in m.group(3)


def split_config(text):
    """The lines of vtysh input text in order, as segments: ("routes",
    [route lines]) for the static route commands, each with the vrf of
    its vrf block, ("cli", [lines]) for the rest, which enters the
    configuration mode again and the vrf block it was in. The lines that
    enter or leave the configuration mode go."""
    segments = []
    config = None
    vrf = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line == "end":
            continue
        if CONFIG_MODE.match(line) and config is None:
            config = line
            continue
        if _route_command(line):
            if vrf is not None and " vrf " not in " %s " % line:
                line = "%s vrf %s" % (line, vrf)
            if not segments or segments[-1][0] != "routes":
                segments.append(("routes", []))
            segments[-1][1].append(line)
            continue
        if VRF_BLOCK.match(line):
            # the block's line goes with the first line of it that stays
            vrf = VRF_BLOCK.match(line).group(1)
            continue
        if line in ("exit", "exit-vrf"):
            # it leaves the block the open part of the input is in
            if segments and segments[-1][0] == "cli":
                segments[-1][1].append(raw)
            vrf = None
            continue
        if line.startswith(OPENERS):
            vrf = None
        if not segments or segments[-1][0] != "cli":
            head = [config] if config else []
            if vrf is not None:
                head.append("vrf %s" % vrf)
            segments.append(("cli", head))
        segments[-1][1].append(raw)
    return [s for s in segments if s[0] == "routes" or s[1]]
