# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Reading classic BGP configuration text.

A file is read line by line in the node context the classic reader keeps:
`router bgp` enters an instance, `address-family` a family of it, `exit`,
`exit-address-family` and any line that only a parent node knows leave
them. Each line of BGP is mapped to settings of a classic state (instances,
peer-groups, neighbors, families) or refused with a reason. Lines of other
daemons are kept as text.

The state is classic state, not model data: where classic behaviour depends
on the order of the lines (which families a neighbor is in), the reader
replays that order and model.py later writes the outcome.
"""

import ipaddress
import json
import re

import model

# The line that ends the classic text of a file: the YANG section follows
# it (lib/model_driven.h).
DIVIDER = "yang-config json"


def is_divider(line):
    return line.split()[:2] == ["yang-config", "json"]


SECTION_NOT_JSON = "the YANG section is no JSON object"


class SectionError(ValueError):
    "A YANG section that is no configuration, at the line of its divider."

    def __init__(self, lineno):
        super().__init__(SECTION_NOT_JSON)
        self.lineno = lineno


def section_data(body, lineno):
    """The document of the YANG section body whose divider is the line
    lineno: {} for nothing but JSON's white space, an empty configuration
    to mgmtd. SectionError for anything else that is no JSON object."""
    if not body.strip(" \t\n\r"):
        return {}
    try:
        data = json.loads(body)
    except ValueError:
        raise SectionError(lineno) from None
    if not isinstance(data, dict):
        raise SectionError(lineno)
    return data


def text_lines(text):
    """The lines of a file's classic text: those before its divider."""
    out = []
    for line in text.splitlines():
        if is_divider(line):
            break
        out.append(line)
    return out


def interface_lines(text):
    """Each line of a file's classic text: (its number, the line, the
    interface whose block it is in or None). A name is one interface,
    whatever VRF the block names."""
    ifname = None
    for lineno, raw in enumerate(text_lines(text), 1):
        words = raw.split()
        if words[:1] in (["interface"], ["int"]) and len(words) > 1:
            ifname = words[1]
        elif words and words[0] in BLOCK_WORDS:
            ifname = None
        yield lineno, raw, ifname


FRR_VERSION_NOTE = (
    "dropped, a configuration means the defaults of the release that reads it"
)
FRR_TRADITIONAL_NOTE = (
    "dropped, traditional is the profile of a configuration that does not set it"
)
FRR_PROFILE_UNKNOWN = "a profile of defaults the model does not know"
REDIRECT_OFF_NOTE = (
    "dropped, zebra always moves the MACs of a segment whose port is down"
)


def frr_line(text):
    """A line no daemon takes, frr version, frr defaults or evpn mh
    redirect-off: (the profile it chooses, datacenter, traditional or None,
    the note on what is dropped or None, the reason it is refused or None).
    None for every other line."""
    words = text.split()
    if words[words[:1] == ["no"] :] == ["evpn", "mh", "redirect-off"]:
        return None, REDIRECT_OFF_NOTE, None
    if words[:2] == ["frr", "version"]:
        return None, FRR_VERSION_NOTE, None
    if words[:2] != ["frr", "defaults"]:
        return None
    if words[2:] == ["datacenter"]:
        return "datacenter", None, None
    if words[2:] == ["traditional"]:
        return "traditional", FRR_TRADITIONAL_NOTE, None
    return None, None, FRR_PROFILE_UNKNOWN


# The families of `address-family AFI [SAFI]` and of `bgp default FAMILY`.
FAMILIES = {
    ("ipv4",): "ipv4-unicast",
    ("ipv4", "unicast"): "ipv4-unicast",
    ("ipv4", "multicast"): "ipv4-multicast",
    ("ipv4", "labeled-unicast"): "ipv4-labeled-unicast",
    ("ipv4", "vpn"): "ipv4-vpn",
    ("ipv4", "flowspec"): "ipv4-flowspec",
    ("ipv6",): "ipv6-unicast",
    ("ipv6", "unicast"): "ipv6-unicast",
    ("ipv6", "multicast"): "ipv6-multicast",
    ("ipv6", "labeled-unicast"): "ipv6-labeled-unicast",
    ("ipv6", "vpn"): "ipv6-vpn",
    ("ipv6", "flowspec"): "ipv6-flowspec",
    ("l2vpn", "evpn"): "l2vpn-evpn",
    ("ipv4", "unreachability"): "ipv4-unreachability",
    ("ipv6", "unreachability"): "ipv6-unreachability",
    ("link-state",): "link-state",
    ("link-state", "link-state"): "link-state",
}
# Families a neighbor can be in but that neighbor-defaults does not have.
NO_DEFAULT = {"ipv4-unreachability", "ipv6-unreachability", "link-state"}
DEFAULT_WORDS = {f: f for f in FAMILIES.values() if f not in NO_DEFAULT}
SAFI_WORDS = [
    "unicast",
    "multicast",
    "labeled-unicast",
    "vpn",
    "flowspec",
    "unreachability",
    "evpn",
]

# The lines of a family a view does not take: classic stores redistribute
# in a view without telling zebra (a view takes no zebra routes), and a
# model bgpd refuses these leaves in a view (bgpd/bgp_model_af_rules.c):
# redistribute, vpn-leaking, the networks of a VPN family.
VIEW_REFUSED = {"redistribute", "import", "export", "rd", "rt", "label", "nexthop"}
VIEW_REASON = "a view takes no redistribution and no VPN leaking or VPN networks"

# The VPN leaking a model bgpd refuses at the commit (bgpd/bgp_model.h).
LEAK_NO_RD = "VPN export without an RD (classic exports nothing, the model refuses it)"
LEAK_NO_RT = (
    "VPN export without a route target (classic exports nothing, the model refuses it)"
)
LEAK_NO_LABEL = (
    "VPN export without a label (classic exports with implicit null, "
    "the model has no form for it)"
)
LEAK_IMPORT_NO_RT = (
    "VPN import without a route target (classic imports nothing, the model refuses it)"
)
LEAK_NO_BASE = "VPN leaking of a VRF without the base instance in the file"
LEAK_SHARED_RD = "VPN export with an RD another instance exports with"
LEAK_SHARED_LABEL = "VPN export with a label another instance exports with"

# Families that only the base instance (and a view) has in the model.
BASE_ONLY = {
    "ipv4-vpn",
    "ipv6-vpn",
    "ipv4-flowspec",
    "ipv6-flowspec",
    "l2vpn-evpn",
    "link-state",
}
UNICAST = {"ipv4-unicast", "ipv6-unicast"}
ROUTES = UNICAST | {
    "ipv4-multicast",
    "ipv6-multicast",
    "ipv4-labeled-unicast",
    "ipv6-labeled-unicast",
}

# First words of the lines the BGP nodes take. A line in an instance whose
# first word is neither here nor in TOP_WORDS is refused: it cannot be told
# whether it belongs to the instance.
BGP_WORDS = {
    "neighbor",
    "bgp",
    "address-family",
    "exit-address-family",
    "timers",
    "network",
    "redistribute",
    "aggregate-address",
    "maximum-paths",
    "distance",
    "table-map",
    "coalesce-time",
    "write-quanta",
    "read-quanta",
    "update-delay",
    "import",
    "export",
    "rd",
    "rt",
    "label",
    "nexthop",
    "segment-routing",
    "sid",
    "bmp",
    "vnc",
    "vrf-policy",
    "advertise-all-vni",
    "advertise",
    "advertise-default-gw",
    "advertise-svi-ip",
    "advertise-pip",
    "advertise-subnet",
    "vni",
    "exit-vni",
    "flooding",
    "dup-addr-detection",
    "default-originate",
    "autort",
    "route-target",
    "use-es-l3nhg",
    "disable-ead-evi-rx",
    "disable-ead-evi-tx",
    "ead-es-frag",
    "ead-es-route-target",
    "enable-resolve-overlay-index",
    "mac-vrf",
    "upa",
    "listen",
    "local-install",
    "distribute",
    "advertisement-delay",
    "use-underlays-nexthop-weight",
}

# First words of lines of the configuration node and of the other daemons'
# nodes: in an instance, such a line leaves it, as the classic reader walks
# up to the node that knows the command.
TOP_WORDS = {
    "interface",
    "int",
    "router",
    "ip",
    "ipv6",
    "vrf",
    "exit-vrf",
    "line",
    "log",
    "hostname",
    "password",
    "enable",
    "debug",
    "frr",
    "service",
    "end",
    "bfd",
    "mpls",
    "segment-routing",
    "affinity-map",
    "access-list",
    "route-map",
    "key",
    "agentx",
    "pbr-map",
    "nexthop-group",
    "l2vpn",
    "allow-reserved-ranges",
    "domainname",
    "allow-external-route-update",
    "zebra",
    "fpm",
    "evpn",
    "pbr",
    "mgmt",
    "rpki",
    "srv6",
    "table",
    "configure",
    "conf",
    "write",
    "sharp",
    "pim",
    "router-id",
}

# First words of the lines that end an interface block of the text, with or
# without an exit before them: the commands of the configuration node that
# neither an interface nor its link-params have a command with. FRR walks up
# to the node that knows a line. A word both have (ip, ipv6, evpn, mpls,
# debug, enable) does not end the block.
BLOCK_WORDS = {
    "access-list",
    "affinity-map",
    "agentx",
    "allow-external-route-update",
    "allow-reserved-ranges",
    "banner",
    "bfd",
    "bgp",
    "domainname",
    "dump",
    "end",
    "exec-timeout",
    "exit",
    "fpm",
    "frr",
    "hostname",
    "key",
    "l2vpn",
    "line",
    "log",
    "mac",
    "memory",
    "mgmt",
    "nexthop-group",
    "nhrp",
    "password",
    "pbr",
    "pbr-map",
    "pseudowire",
    "quit",
    "route-map",
    "router",
    "router-id",
    "rpki",
    "segment-routing",
    "service",
    "username",
    "vni",
    "vrf",
    "zebra",
}

# Top-level BGP lines that define policy objects (frr-bgp-policy). They are
# kept as text here, policy.py reads them with the other policy objects.
POLICY_TOP = re.compile(
    r"^bgp (as-path access-list|community-list|extcommunity-list|"
    r"large-community-list|community alias) "
)

POLICY_REASON = "a binding of a route-map or a list: not built in a model bgpd"
DELAY_TIMER_REASON = (
    "the route-map delay timer: a router that sets it keeps a classic bgpd"
)
# The families of a neighbor whose bindings a model bgpd builds (the
# rows of name_rows[] in bgpd/bgp_model_neighbor_af.c, AF_UNICAST in
# bgpd/bgp_model_rules.c), and the families of the bindings of an
# instance's family (bgp_model_af_built in bgpd/bgp_model_af_rules.c).
RIB_MAP_FAMILIES = {"ipv4-unicast", "ipv4-multicast", "ipv6-unicast"}
# A neighbor's binding: (the leaf of its direction, the kind of object it
# names, the context its map is applied in)
NEIGHBOR_BINDINGS = {
    "route-map": ("%s-route-map", "route-map", "bgp-%s"),
    "prefix-list": ("%s-prefix-list", "prefix-list", None),
    "distribute-list": ("%s-access-list", "access-list", None),
    "filter-list": ("%s-as-path-list", "as-path-list", None),
}
# The families in which bgpd builds each binding of a neighbor (name_rows[]
# and the conditional advertisement in bgpd/bgp_model_neighbor_af.c); EVPN,
# which has them too, is not converted.
_TABLES = ROUTES | {"ipv4-vpn", "ipv6-vpn"}
_FLOWSPEC = {"ipv4-flowspec", "ipv6-flowspec"}
NEIGHBOR_BINDING_FAMILIES = {
    "route-map": _TABLES | _FLOWSPEC,
    "prefix-list": _TABLES,
    "distribute-list": _TABLES,
    "filter-list": _TABLES | _FLOWSPEC,
    "unsuppress-map": _TABLES,
    "advertise-map": _TABLES,
    "default-originate": ROUTES,
}


# Keywords written short: vtysh takes the start of a keyword that no other
# keyword at its place starts with. (the words before it, the short word,
# the keyword)
SHORT_KEYWORDS = [
    (["bgp"], "long-lived", "long-lived-graceful-restart"),
    (["neighbor", None], "shut", "shutdown"),
]


def full_keywords(words, short_keywords=SHORT_KEYWORDS):
    """words with the keywords of short_keywords (as SHORT_KEYWORDS)
    written out."""
    words = list(words)
    for before, short, keyword in short_keywords:
        at = len(before)
        if (
            len(words) > at
            and words[at] == short
            and all(b is None or b == w for b, w in zip(before, words))
        ):
            words[at] = keyword
    return words


class Refused(Exception):
    """A line the converter does not map. reason says why."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Peer:
    """A neighbor, an interface neighbor or a peer-group of an instance.

    leaves holds the session settings and af the settings per family, both
    as nested dictionaries of model leaf names. active is the classic set
    of families the peer is in, after the lines so far."""

    def __init__(self, kind, key, line):
        self.kind = kind
        self.key = key
        self.line = line
        self.leaves = {}
        self.af = {}
        self.active = set()
        self.group = None


class Instance:
    """A classic `router bgp`: kind is "base", "vrf" or "view"."""

    def __init__(self, kind, name, asn, line):
        self.kind = kind
        self.name = name
        self.asn = asn
        self.line = line
        self.leaves = {}
        self.af = {}
        self.peers = {}
        self.groups = {}
        self.default_af = {"ipv4-unicast"}
        # listen ranges: network -> (group name, lineno, text)
        self.ranges = {}

    def has_family(self, family):
        return self.kind != "vrf" or family not in BASE_ONLY


class Result:
    """What a file holds: the instances, the text kept for the other
    daemons, the refused lines and the settings for all instances."""

    def __init__(self):
        self.instances = {}
        self.all_instances = {}
        self.interfaces = {}
        self.kept = []
        self.refusals = []
        self.bgp_lines = 0
        self.comments_dropped = 0
        # the profile of defaults the file chose (frr defaults), None for
        # traditional (the last line decides, as it did in the daemons),
        # what was dropped of the frr lines and how many there were
        self.profile = None
        # (lineno, text) of the line that chose the profile, None for none
        self.profile_line = None
        self.notes = []
        self.frr_lines = 0
        # the policy objects the BGP names: (lineno, text, kind, key, the
        # context of a route-map's binding or None)
        self.refs = []

    def refuse(self, lineno, text, reason, follows=False):
        self.refusals.append((lineno, text, reason, follows))


def put(tree, path, value):
    """Set the leaf at path (names separated by /) in a nested dict."""
    keys = path.split("/")
    for key in keys[:-1]:
        tree = tree.setdefault(key, {})
    tree[keys[-1]] = value


def drop(tree, path):
    """Take the leaf at path away, and the containers it leaves empty."""
    keys = path.split("/")
    if len(keys) > 1:
        sub = tree.get(keys[0])
        if isinstance(sub, dict):
            drop(sub, "/".join(keys[1:]))
            if not sub:
                del tree[keys[0]]
        return
    tree.pop(keys[0], None)


# Peer flags classic bgpd has on by default and inverts (flags_invert,
# af_flags_invert): their no form is an override, not a return to the
# group's value. extended-nexthop only for interface neighbors.
ON_BY_DEFAULT = {
    "enforce-first-as",
    "capability/hostname",
    "send-community/standard",
    "send-community/extended",
    "send-community/large",
}


def _on_by_default(peer, leaf):
    if leaf == "capability/extended-next-hop":
        return peer.kind == "interface-neighbor"
    return leaf in ON_BY_DEFAULT


def parse_asn(word):
    """An AS number, in plain or dot notation."""
    m = re.fullmatch(r"(\d+)\.(\d+)", word)
    if m and int(m.group(1)) <= 65535 and int(m.group(2)) <= 65535:
        word = str(int(m.group(1)) * 65536 + int(m.group(2)))
    if not re.fullmatch(r"\d+", word):
        raise Refused("AS number %s" % word)
    asn = int(word)
    if not 1 <= asn <= 4294967295:
        raise Refused("AS number %s out of range" % word)
    return asn


def parse_remote_as(word):
    if word in ("internal", "external", "auto"):
        return word
    return parse_asn(word)


def parse_int(word, low, high):
    if not re.fullmatch(r"\d+", word) or not low <= int(word) <= high:
        raise Refused("%s is not a number in %d..%d" % (word, low, high))
    return int(word)


def is_address(word):
    try:
        ipaddress.ip_address(word)
    except ValueError:
        return False
    return True


def parse_prefix(word, family):
    if "/" not in word:
        raise Refused("a prefix without a length (classful form)")
    try:
        net = ipaddress.ip_network(word, strict=False)
    except ValueError:
        raise Refused("%s is not a prefix" % word)
    if (net.version == 4) != family.startswith("ipv4"):
        raise Refused("prefix %s in family %s" % (word, family))
    return str(net)


def parse_admin(word):
    """The typed form of an RD or RT in ASN:NN or A.B.C.D:NN: the case name
    (as2, as4, ipv4) and its two numbers or address and number."""
    m = re.fullmatch(r"(\S+):(\d+)", word)
    if not m:
        raise Refused("%s is not ASN:NN or A.B.C.D:NN" % word)
    admin, num = m.group(1), int(m.group(2))
    if re.fullmatch(r"\d+", admin):
        asn = int(admin)
        if asn <= 65535 and num <= 4294967295:
            return "as2", asn, num
        if asn <= 4294967295 and num <= 65535:
            return "as4", asn, num
        raise Refused("%s does not fit an AS of 2 or 4 bytes" % word)
    try:
        ipaddress.IPv4Address(admin)
    except ValueError:
        raise Refused("%s is not ASN:NN or A.B.C.D:NN" % word)
    if num > 65535:
        raise Refused("%s: the number after an address is 16 bits" % word)
    return "ipv4", admin, num


def _rd(word):
    case, admin, num = parse_admin(word)
    return {case: {"administrator": admin, "assigned-number": num}}


def _rt(word):
    case, admin, num = parse_admin(word)
    return case, {"global-admin": admin, "local-admin": num}


# --------------------------------------------------------------------------
# Session settings of a neighbor or a peer-group: the text after
# `neighbor KEY`, matched whole, and the leaves it sets.

_N = r"(\d+)"


def _bfd_params(m):
    return [
        ("bfd/enabled", True),
        ("bfd/detect-multiplier", int(m.group(1))),
        ("bfd/receive-interval", int(m.group(2))),
        ("bfd/transmit-interval", int(m.group(3))),
    ]


def _local_as(m):
    """The whole local-as setting: the classic command sets each option,
    so one it leaves out is off, also when an earlier line set it."""
    return [
        ("local-as/as-number", parse_asn(m.group(1))),
        ("local-as/prepend-on-receive", not m.group(2)),
        ("local-as/prepend-instance-as-on-send", not m.group(3)),
        ("local-as/dual-as", bool(m.group(4))),
    ]


def _update_source(m):
    src = m.group(1)
    if is_address(src):
        return [("transport/source-address", src)]
    return [("transport/source-interface", src)]


def _shutdown(m):
    leaves = [("admin-state", "disable")]
    if m.group(1):
        leaves.append(("shutdown-message", m.group(1)))
    return leaves


def _rtt(m):
    leaves = [("shutdown-on-high-rtt/threshold", int(m.group(1)))]
    if m.group(2):
        leaves.append(("shutdown-on-high-rtt/count", int(m.group(2))))
    return leaves


SESSION = [
    (r"description (.+)", lambda m: [("description", m.group(1))]),
    (
        r"disable-link-bw-encoding-ieee",
        lambda m: [("link-bandwidth-encoding", "uint32")],
    ),
    (
        r"local-link-id %s" % _N,
        lambda m: [("link-state-local-link-id", parse_int(m.group(1), 1, 4294967295))],
    ),
    (r"password (\S+)", lambda m: [("tcp-md5-password", m.group(1))]),
    (r"shutdown(?: message (.+))?", _shutdown),
    (r"shutdown rtt %s(?: count %s)?" % (_N, _N), _rtt),
    (
        r"timers %s %s" % (_N, _N),
        lambda m: [
            ("timers/keepalive", int(m.group(1))),
            ("timers/holdtime", int(m.group(2))),
        ],
    ),
    (r"timers connect %s" % _N, lambda m: [("timers/connect-retry", int(m.group(1)))]),
    (r"timers delayopen %s" % _N, lambda m: [("timers/delay-open", int(m.group(1)))]),
    (
        r"advertisement-interval %s" % _N,
        lambda m: [("timers/advertisement-interval", int(m.group(1)))],
    ),
    (r"update-source (\S+)", _update_source),
    (r"ebgp-multihop", lambda m: [("ebgp-multihop", 255)]),
    (r"ebgp-multihop %s" % _N, lambda m: [("ebgp-multihop", int(m.group(1)))]),
    (r"ttl-security hops %s" % _N, lambda m: [("ttl-security-hops", int(m.group(1)))]),
    (
        r"(?:disable-connected-check|enforce-multihop)",
        lambda m: [("connected-check", False)],
    ),
    (r"enforce-first-as", lambda m: [("enforce-first-as", True)]),
    (r"bfd", lambda m: [("bfd/enabled", True)]),
    (r"bfd %s %s %s" % (_N, _N, _N), _bfd_params),
    (
        r"bfd profile (\S+)",
        lambda m: [("bfd/enabled", True), ("bfd/profile", m.group(1))],
    ),
    (r"bfd strict", lambda m: [("bfd/wait-for-bfd-up", True)]),
    (
        r"bfd strict hold-time %s" % _N,
        lambda m: [
            ("bfd/enabled", True),
            ("bfd/wait-for-bfd-up", True),
            ("bfd/wait-for-bfd-up-time", int(m.group(1))),
        ],
    ),
    (
        r"bfd check-control-plane-failure",
        lambda m: [("bfd/enabled", True), ("bfd/check-control-plane-failure", True)],
    ),
    (r"capability dynamic", lambda m: [("capability/dynamic", True)]),
    (
        r"capability extended-nexthop",
        lambda m: [("capability/extended-next-hop", True)],
    ),
    (r"capability software-version", lambda m: [("capability/software-version", True)]),
    (
        r"capability software-version latest-encoding",
        lambda m: [
            ("capability/software-version", True),
            ("capability/software-version-latest-encoding", True),
        ],
    ),
    (r"capability link-local", lambda m: [("capability/link-local-next-hop", True)]),
    (r"capability fqdn", lambda m: [("capability/hostname", True)]),
    (r"dont-capability-negotiate", lambda m: [("capability/negotiation", False)]),
    (r"strict-capability-match", lambda m: [("capability/strict-match", True)]),
    (
        r"override-capability",
        lambda m: [("capability/ignore-received-capabilities", True)],
    ),
    (
        r"local-as (\S+)(?:( no-prepend)(?:( replace-as))?)?( dual-as)?",
        _local_as,
    ),
    (r"port %s" % _N, lambda m: [("transport/remote-port", int(m.group(1)))]),
    (r"passive", lambda m: [("transport/passive-mode", True)]),
    (r"tcp-mss %s" % _N, lambda m: [("transport/tcp-mss", int(m.group(1)))]),
    (r"ip-transparent", lambda m: [("transport/ip-transparent", True)]),
    (r"solo", lambda m: [("advertise-routes-back", False)]),
    (r"graceful-restart", lambda m: [("graceful-restart/mode", "restarter")]),
    (r"graceful-restart-helper", lambda m: [("graceful-restart/mode", "helper")]),
    (r"graceful-restart-disable", lambda m: [("graceful-restart/mode", "disable")]),
    (r"graceful-shutdown", lambda m: [("graceful-shutdown", True)]),
    (
        r"local-role (provider|rs-server|rs-client|customer|peer)( strict-mode)?",
        lambda m: [("local-role", m.group(1))]
        + ([("local-role-strict-mode", True)] if m.group(2) else []),
    ),
    (r"oad", lambda m: [("one-administrative-domain", True)]),
    (r"aigp", lambda m: [("aigp", True)]),
    (
        r"sender-as-path-loop-detection",
        lambda m: [("suppress-routes-with-peer-as", True)],
    ),
    (
        r"(?:send-)?extended-optional-parameters",
        lambda m: [("open-extended-optional-parameters", True)],
    ),
    (
        r"path-attribute discard((?: \d+)+)",
        lambda m: [("discard-attributes", _ints(m))],
    ),
    (
        r"path-attribute treat-as-withdraw((?: \d+)+)",
        lambda m: [("treat-as-withdraw-attributes", _ints(m))],
    ),
    (
        r"send-nexthop-characteristics",
        lambda m: [("send-next-hop-characteristics", True)],
    ),
    (r"extended-link-bandwidth", lambda m: [("extended-link-bandwidth", True)]),
]


def _ints(m):
    return [int(x) for x in m.group(1).split()]


# --------------------------------------------------------------------------
# Family settings of a neighbor or a peer-group.


def _remove_private(m):
    all_, replace = bool(m.group(1)), bool(m.group(2))
    value = {
        (False, False): "if-only-private",
        (True, False): "all",
        (False, True): "replace-if-only-private",
        (True, True): "replace-all",
    }[(all_, replace)]
    return [("remove-private-as", value)]


def _allowas(arg):
    if arg is None:
        return [("allow-own-as", 3)]
    if arg == "origin":
        return [("allow-own-as", "origin")]
    return [("allow-own-as", parse_int(arg, 1, 10))]


def _orf(m):
    """capability orf prefix-list: send and both set send, receive and
    both set receive; a line adds to what an earlier one set."""
    mode = m.group(1)
    return [
        ("orf-prefix-list/%s" % leaf, True)
        for leaf in ("send", "receive")
        if mode in (leaf, "both")
    ]


def _send_community(m):
    kinds = {
        None: ["standard"],
        "standard": ["standard"],
        "extended": ["extended"],
        "large": ["large"],
        "both": ["standard", "extended"],
        "all": ["standard", "extended", "large"],
    }[m.group(1)]
    return [("send-community/" + k, True) for k in kinds]


def _max_prefix(m):
    leaves = [("prefix-limit/maximum", int(m.group(1)))]
    if m.group(2):
        leaves.append(("prefix-limit/warning-threshold", int(m.group(2))))
    rest = (m.group(3) or "").split()
    while rest:
        word = rest.pop(0)
        if word == "warning-only":
            leaves.append(("prefix-limit/warning-only", True))
        elif word == "force":
            leaves.append(("prefix-limit/count-rejected-routes", True))
        elif word == "restart" and rest:
            leaves.append(("prefix-limit/restart-interval", int(rest.pop(0))))
        else:
            raise Refused("maximum-prefix option %s" % word)
    return leaves


def _dampening(m):
    leaves = [("dampening/enabled", True)]
    if m.group(1):
        nums = [int(x) for x in m.group(1).split()]
        names = [
            "half-life",
            "reuse-threshold",
            "suppress-threshold",
            "max-suppress-time",
        ]
        if len(nums) not in (1, 4):
            raise Refused("dampening takes 1 or 4 numbers")
        leaves += [("dampening/" + n, v) for n, v in zip(names, nums)]
    return leaves


def _unchanged(m):
    kinds = m.group(1).split() or ["as-path", "next-hop", "med"]
    return [("send-unchanged/" + k, True) for k in kinds]


PEER_AF = [
    (
        r"next-hop-self( force)?",
        lambda m: [("next-hop-self/enabled", True)]
        + ([("next-hop-self/force", True)] if m.group(1) else []),
    ),
    (r"route-reflector-client", lambda m: [("route-reflector-client", True)]),
    (r"route-server-client", lambda m: [("route-server-client", True)]),
    (r"soft-reconfiguration inbound", lambda m: [("keep-pre-policy-routes", True)]),
    (r"addpath-tx-all-paths", lambda m: [("addpath/send", "all")]),
    (
        r"addpath-tx-bestpath-per-AS",
        lambda m: [("addpath/send", "best-per-neighbor-as")],
    ),
    (
        r"addpath-tx-best-selected %s" % _N,
        lambda m: [
            ("addpath/send", "best-selected"),
            ("addpath/best-selected-count", int(m.group(1))),
        ],
    ),
    (r"disable-addpath-rx", lambda m: [("addpath/receive", False)]),
    (
        r"addpath-rx-paths-limit %s" % _N,
        lambda m: [("addpath/receive-paths-limit", int(m.group(1)))],
    ),
    (r"default-originate", lambda m: [("default-originate/enabled", True)]),
    (r"remove-private-AS( all)?( replace-AS)?", _remove_private),
    (r"as-override", lambda m: [("as-override", True)]),
    (r"capability orf prefix-list (send|receive|both)", _orf),
    (r"send-community(?: (standard|extended|large|both|all))?", _send_community),
    (
        r"send-community extended rpki",
        lambda m: [("send-community/extended-rpki", True)],
    ),
    (r"soo (\S+)", lambda m: [("site-of-origin", dict([_rt(m.group(1))]))]),
    (
        r"maximum-prefix %s(?: (\d+))?((?: (?:warning-only|force|restart \d+))*)" % _N,
        _max_prefix,
    ),
    (
        r"maximum-prefix-out %s" % _N,
        lambda m: [("advertised-prefix-limit", int(m.group(1)))],
    ),
    (r"weight %s" % _N, lambda m: [("weight", int(m.group(1)))]),
    (r"attribute-unchanged((?: (?:as-path|next-hop|med))*)", _unchanged),
    (r"dampening((?: \d+)*)", _dampening),
    (r"accept-own", lambda m: [("accept-own", True)]),
    (r"nexthop-local unchanged", lambda m: [("link-local-next-hop-unchanged", True)]),
    (r"upa", lambda m: [("upa", True)]),
]


# Family settings that name a policy object.
PEER_AF_POLICY = re.compile(
    r"^((route-map|prefix-list|filter-list|distribute-list) \S+ (in|out)|"
    r"unsuppress-map \S+|advertise-map \S+ (exist-map|non-exist-map) \S+|"
    r"default-originate route-map \S+)$"
)

# The families in which bgpd builds each family setting of a neighbor (the
# rows of bgp_model_neighbor_leaves in bgpd/bgp_model_rules.c). A setting
# in another family is refused by bgpd, so here too.
_VPN = {"ipv4-vpn", "ipv6-vpn"}
_FS = {"ipv4-flowspec", "ipv6-flowspec"}
_EVPN = {"l2vpn-evpn"}
_UNR = {"ipv4-unreachability", "ipv6-unreachability"}
PEER_AF_FAMILIES = {
    "route-reflector-client": ROUTES | _VPN | _FS | _EVPN,
    "route-server-client": ROUTES | _VPN | _FS | _EVPN,
    "keep-pre-policy-routes": ROUTES | _VPN | _FS | _EVPN,
    "send-unchanged": ROUTES | _VPN | _FS | _EVPN,
    "next-hop-self": ROUTES | _VPN | _EVPN,
    "allow-own-as": ROUTES | _VPN | _EVPN | _UNR,
    "remove-private-as": ROUTES | _VPN,
    "as-override": ROUTES | _VPN,
    "send-community": ROUTES | _VPN,
    "site-of-origin": ROUTES | _VPN | _EVPN,
    "weight": ROUTES | _VPN,
    "advertised-prefix-limit": ROUTES | _VPN | _UNR,
    "default-originate": ROUTES,
    "upa": ROUTES,
    "orf-prefix-list": ROUTES,
    "dampening": ROUTES,
    "accept-own": _VPN,
    "link-local-next-hop-unchanged": {"ipv6-unicast"},
    "prefix-limit": ROUTES | _VPN | _EVPN | _UNR,
    "addpath": ROUTES | _VPN | _EVPN,
}


# --------------------------------------------------------------------------
# Instance settings: `bgp ...` and the other lines of the instance node.
# (form, leaf, value of the form, value of its no form or None: refused)

INSTANCE_BOOL = [
    ("bgp ebgp-requires-policy", "ebgp-requires-policy", True, False),
    ("bgp network import-check", "network-requires-rib-route", True, False),
    ("bgp log-neighbor-changes", "log-neighbor-state-changes", True, False),
    ("bgp default show-hostname", "display/peer-hostname", True, False),
    ("bgp default show-nexthop-hostname", "display/next-hop-hostname", True, False),
    ("bgp deterministic-med", "best-path/med/deterministic", True, False),
    ("bgp always-compare-med", "best-path/med/always-compare", True, False),
    ("bgp bestpath compare-routerid", "best-path/compare-router-id", True, False),
    ("bgp bestpath as-path ignore", "best-path/compare-as-path-length", False, True),
    (
        "bgp bestpath as-path confed",
        "best-path/include-confederation-in-as-path-length",
        True,
        False,
    ),
    (
        "bgp bestpath peer-type multipath-relax",
        "best-path/multipath/allow-ebgp-and-ibgp",
        True,
        False,
    ),
    ("bgp bestpath aigp", "best-path/compare-aigp", True, False),
    (
        "bgp client-to-client reflection",
        "route-reflection/client-to-client",
        True,
        False,
    ),
    (
        "bgp route-reflector allow-outbound-policy",
        "route-reflection/apply-outbound-set-actions",
        True,
        False,
    ),
    ("bgp fast-external-failover", "fast-external-failover", True, False),
    ("bgp fast-convergence", "fast-convergence", True, False),
    ("bgp reject-as-sets", "reject-as-sets", True, False),
    ("bgp suppress-duplicates", "suppress-duplicate-updates", True, False),
    (
        "bgp hard-administrative-reset",
        "send-hard-reset-on-administrative-reset",
        True,
        False,
    ),
    ("bgp suppress-fib-pending", "advertise-after-fib-install", True, False),
    ("bgp graceful-shutdown", "graceful-shutdown", True, False),
    ("bgp allow-martian-nexthop", "accept-martian-next-hop", True, False),
    (
        "bgp disable-ebgp-connected-route-check",
        "ebgp-next-hop-connected-check",
        False,
        True,
    ),
    ("bgp enforce-first-as", "neighbor-defaults/enforce-first-as", True, False),
    (
        "bgp default dynamic-capability",
        "neighbor-defaults/capability/dynamic",
        True,
        False,
    ),
    (
        "bgp default link-local-capability",
        "neighbor-defaults/capability/link-local-next-hop",
        True,
        False,
    ),
    (
        "bgp default software-version-capability",
        "neighbor-defaults/capability/software-version",
        True,
        False,
    ),
    (
        "bgp graceful-restart preserve-fw-state",
        "graceful-restart/preserve-forwarding-state",
        True,
        False,
    ),
    ("bgp graceful-restart notification", "graceful-restart/notification", True, False),
    (
        "bgp graceful-restart disable-eor",
        "graceful-restart/send-end-of-rib",
        False,
        None,
    ),
    ("bgp ipv6-auto-ra", "router-advertisement-on-interface-neighbors", True, False),
    ("bgp graceful-restart", "graceful-restart/mode", "restarter", None),
    ("bgp graceful-restart-disable", "graceful-restart/mode", "disable", None),
    ("bgp shutdown", "admin-state", "disable", None),
    ("use-underlays-nexthop-weight", "use-underlay-next-hop-weight", True, False),
    (
        "bgp default-originate set-only-unconditional",
        "default-originate/set-only-route-map",
        "unconditional",
        "require-route",
    ),
]
INSTANCE_BOOL = {form: (leaf, yes, no) for form, leaf, yes, no in INSTANCE_BOOL}


def _multipath_relax(m):
    leaves = [("best-path/multipath/allow-different-neighbor-as", True)]
    if m.group(1) == "as-set":
        leaves.append(("best-path/multipath/generate-as-set", True))
    return leaves


def _med(m):
    names = {
        "confed": "compare-confederation-paths",
        "missing-as-worst": "missing-as-worst",
    }
    return [("best-path/med/" + names[w], True) for w in m.group(1).split()]


def _cluster_id(m):
    word = m.group(1)
    if re.fullmatch(r"\d+", word):
        word = str(ipaddress.IPv4Address(int(word)))
    return [("route-reflection/cluster-id", str(ipaddress.IPv4Address(word)))]


def _update_delay(m):
    leaves = [("update-delay/maximum-delay", int(m.group(1)))]
    if m.group(2):
        leaves.append(("update-delay/establish-wait", int(m.group(2))))
    return leaves


def _max_med(m):
    if m.group(1) == "administrative":
        leaves = [("max-med/administrative", True)]
        if m.group(3):
            leaves.append(("max-med/administrative-med", int(m.group(3))))
        return leaves
    if not m.group(2):
        raise Refused("max-med on-startup needs a period")
    leaves = [("max-med/on-startup-period", int(m.group(2)))]
    if m.group(3):
        leaves.append(("max-med/on-startup-med", int(m.group(3))))
    return leaves


INSTANCE = [
    (
        r"advertisement-delay %s" % _N,
        lambda m: [("advertisement-delay", int(m.group(1)))],
    ),
    (
        r"bgp suppress-fib-pending %s" % _N,
        lambda m: [
            ("advertise-after-fib-install", True),
            ("advertise-after-fib-install-delay", int(m.group(1))),
        ],
    ),
    (
        r"bgp shutdown message (.+)",
        lambda m: [("admin-state", "disable"), ("shutdown-message", m.group(1))],
    ),
    (
        r"bgp shutdown no-notify",
        lambda m: [("admin-state", "disable"), ("shutdown-sends-notification", False)],
    ),
    (
        r"bgp router-id (\S+)",
        lambda m: [("router-id", str(ipaddress.IPv4Address(m.group(1))))],
    ),
    (r"bgp cluster-id (\S+)", _cluster_id),
    (
        r"bgp confederation identifier (\S+)",
        lambda m: [("confederation/identifier", parse_asn(m.group(1)))],
    ),
    (r"bgp bestpath as-path multipath-relax(?: (as-set|no-as-set))?", _multipath_relax),
    (r"bgp bestpath med((?: (?:confed|missing-as-worst))+)", _med),
    (
        r"bgp default local-preference %s" % _N,
        lambda m: [("default-local-preference", int(m.group(1)))],
    ),
    (
        r"bgp graceful-restart restart-time %s" % _N,
        lambda m: [("graceful-restart/restart-time", int(m.group(1)))],
    ),
    (
        r"bgp graceful-restart stalepath-time %s" % _N,
        lambda m: [("graceful-restart/stale-path-time", int(m.group(1)))],
    ),
    (
        r"bgp graceful-restart select-defer-time %s" % _N,
        lambda m: [("graceful-restart/select-defer-time", int(m.group(1)))],
    ),
    (
        r"bgp graceful-restart rib-stale-time %s" % _N,
        lambda m: [("graceful-restart/rib-stale-time", int(m.group(1)))],
    ),
    (
        r"bgp long-lived-graceful-restart stale-time %s" % _N,
        lambda m: [("graceful-restart/long-lived-stale-time", int(m.group(1)))],
    ),
    (
        r"bgp minimum-holdtime %s" % _N,
        lambda m: [("minimum-holdtime", int(m.group(1)))],
    ),
    (
        r"bgp labeled-unicast (ipv4-|ipv6-)?explicit-null",
        lambda m: [("labeled-unicast-explicit-null", (m.group(1) or "both-")[:-1])],
    ),
    (
        r"bgp bestpath bandwidth (ignore|skip-missing|default-weight-for-missing)",
        lambda m: [("best-path/link-bandwidth", m.group(1))],
    ),
    (
        r"bgp default software-version-capability latest-encoding",
        lambda m: [
            ("neighbor-defaults/capability/software-version", True),
            ("neighbor-defaults/capability/software-version-latest-encoding", True),
        ],
    ),
    (r"(?:bgp )?update-delay %s(?: %s)?" % (_N, _N), _update_delay),
    (r"bgp max-med (administrative|on-startup)(?: (\d+))?(?: (\d+))?", _max_med),
    (
        r"timers bgp %s %s" % (_N, _N),
        lambda m: [
            ("neighbor-defaults/timers/keepalive", int(m.group(1))),
            ("neighbor-defaults/timers/holdtime", int(m.group(2))),
        ],
    ),
    (
        r"bgp tcp-keepalive %s %s %s" % (_N, _N, _N),
        lambda m: [
            ("tcp-keepalive/idle", int(m.group(1))),
            ("tcp-keepalive/interval", int(m.group(2))),
            ("tcp-keepalive/probes", int(m.group(3))),
        ],
    ),
    (
        r"coalesce-time %s" % _N,
        lambda m: [("update-group-coalesce-time", int(m.group(1)))],
    ),
    (r"write-quanta %s" % _N, lambda m: [("packets-per-write", int(m.group(1)))]),
    (r"read-quanta %s" % _N, lambda m: [("packets-per-read", int(m.group(1)))]),
    (
        r"bgp conditional-advertisement timer %s" % _N,
        lambda m: [("conditional-advertisement-interval", int(m.group(1)))],
    ),
    (
        r"bgp default-originate timer %s" % _N,
        lambda m: [("default-originate/evaluation-interval", int(m.group(1)))],
    ),
]

# Settings a model bgpd refuses at the commit, as it refuses them: a file
# that needs one stays classic.
SRV6_REASON = "SRv6: a model bgpd refuses every SRv6 setting"
PER_NEXT_HOP_REASON = (
    "label vpn export allocation-mode per-nexthop: a model bgpd refuses"
    " export-label-allocation per-next-hop"
)
MULTI_DOMAIN_REASON = (
    "mpls bgp l3vpn-multi-domain-switching: a model bgpd refuses"
    " l3vpn-multi-domain-switching true"
)

# Ranges of dynamic neighbors a model bgpd refuses (bgpd/bgp_model_rules.c,
# the rules of a range).
RANGE_NO_REMOTE_AS = (
    "the group of a listen range sets no remote-as: a dynamic neighbor takes"
    " its remote-as from the group of its range"
)
RANGE_BIND_INTERFACE = (
    "the group of a listen range has a bind-interface: a dynamic neighbor's"
    " connection comes in on any interface of the instance"
)
RANGE_NO_FAMILY = (
    "the group of a listen range enables no address family: bgpd accepts no"
    " dynamic neighbor without one"
)
RANGE_LINK_LOCAL = "a listen range in fe80::/10: a range takes no link-local addresses"
RANGE_MAPPED = (
    "a listen range in ::ffff:0:0/96: IPv4 addresses in IPv6 spelling, which no"
    " IPv4 connection finds"
)
RANGE_OVERLAP = "listen ranges of one instance overlap (classic refuses the line)"
RANGE_SHARED = (
    "listen ranges of the base instance and a view overlap: they share the"
    " listening socket of the default VRF"
)

# Instance lines refused with a known reason, and whether the line opens a
# block of its own (whose lines follow the refusal).
INSTANCE_REFUSED = [
    (r"segment-routing srv6", SRV6_REASON, True),
    (r"(segment-routing|sid) .*", SRV6_REASON, False),
    (r"bgp bestpath prefer-mpls-over-srv6", SRV6_REASON, False),
    (r"bmp targets .*", "BMP: not in the model yet", True),
    (r"bmp .*", "BMP: not in the model yet", False),
    (r"(vnc|vrf-policy) .*", "VNC: no model", True),
]

# Top-level lines of bgpd: settings for all instances.
GLOBAL_BOOL = {
    "bgp send-extra-data zebra": ("send-extra-data-to-zebra", True, False),
    "bgp no-rib": ("install-routes-in-rib", False, True),
    "bgp suppress-fib-pending": ("advertise-after-fib-install", True, False),
    "bgp graceful-shutdown": ("graceful-shutdown", True, False),
    "bgp ipv6-auto-ra": ("router-advertisement-on-interface-neighbors", True, False),
    "bgp graceful-restart": ("graceful-restart/mode", "restarter", None),
    "bgp graceful-restart-disable": ("graceful-restart/mode", "disable", None),
    "bgp graceful-restart preserve-fw-state": (
        "graceful-restart/preserve-forwarding-state",
        True,
        False,
    ),
    "bgp snmp traps rfc4273": ("snmp/traps/rfc4273", True, False),
    "bgp snmp traps rfc4382": ("snmp/traps/rfc4382", True, False),
    "bgp snmp traps bgp4-mibv2": ("snmp/traps/bgp4-mibv2", True, False),
}

# The kinds of `dump bgp KIND PATH [INTERVAL]`: the container of mrt-dump
# and the extended timestamps.
MRT_DUMP_KINDS = {
    "all": ("all-messages", False),
    "all-et": ("all-messages", True),
    "updates": ("updates", False),
    "updates-et": ("updates", True),
    "routes-mrt": ("routing-table", None),
}


def _mrt_interval(text):
    """Seconds of a classic dump interval: digits with h and m parts, as
    bgpd read it (1h30m, 90m, 3600)."""
    m = re.fullmatch(r"(?:(\d+)[hH])?(?:(\d+)[mM])?(\d*)", text)
    if not m or not text:
        raise Refused("malformed MRT dump interval %s" % text)
    hours, minutes, seconds = (int(g) if g else 0 for g in m.groups())
    total = hours * 3600 + minutes * 60 + seconds
    if total == 0:
        raise Refused("malformed MRT dump interval %s" % text)
    return total


def _mrt_dump(words):
    """The container of mrt-dump and its leaves of a `dump bgp KIND PATH
    [INTERVAL]` line."""
    if len(words) not in (4, 5) or words[2] not in MRT_DUMP_KINDS:
        raise Refused("dump line the model does not take: %s" % " ".join(words))
    kind, et = MRT_DUMP_KINDS[words[2]]
    leaves = [("mrt-dump/%s/path" % kind, words[3])]
    if len(words) == 5:
        leaves.append(("mrt-dump/%s/interval" % kind, _mrt_interval(words[4])))
    if et:
        leaves.append(("mrt-dump/%s/extended-timestamp" % kind, True))
    return kind, leaves


GLOBAL = [
    (
        r"bgp input-queue-limit %s" % _N,
        lambda m: [("input-queue-limit", int(m.group(1)))],
    ),
    (
        r"bgp output-queue-limit %s" % _N,
        lambda m: [("output-queue-limit", int(m.group(1)))],
    ),
    (r"bgp session-dscp %s" % _N, lambda m: [("session-dscp", int(m.group(1)))]),
    (
        r"bgp suppress-fib-pending %s" % _N,
        lambda m: [
            ("advertise-after-fib-install", True),
            ("advertise-after-fib-install-delay", int(m.group(1))),
        ],
    ),
    (r"bgp update-delay %s(?: %s)?" % (_N, _N), lambda m: _update_delay(m)),
    (
        r"bgp advertisement-delay %s" % _N,
        lambda m: [("advertisement-delay", int(m.group(1)))],
    ),
    (
        r"bgp graceful-restart (restart-time|stalepath-time|select-defer-time|rib-stale-time) %s"
        % _N,
        lambda m: [("graceful-restart/" + GR_TIMES[m.group(1)], int(m.group(2)))],
    ),
]

GR_TIMES = {
    "restart-time": "restart-time",
    "stalepath-time": "stale-path-time",
    "select-defer-time": "select-defer-time",
    "rib-stale-time": "rib-stale-time",
}


REDIST = {
    "kernel": "kernel",
    "connected": "connected",
    "static": "static",
    "ospf": "ospf",
    "ospf6": "ospf",
    "isis": "isis",
    "sharp": "sharp",
    "openfabric": "openfabric",
    "local": "local",
}
REDIST_V4_ONLY = {"ospf"}
REDIST_V6_ONLY = {"ospf6"}


class Reader:
    """Reads the lines of one configuration file."""

    def __init__(self):
        self.res = Result()
        self.inst = None
        self.family = None
        self.broken = False
        self.sink = False
        self.interface = None
        self.imports = []
        self.leaks = []  # (lineno, text, instance, family, "import" or "export")

    # ------------------------------------------------------------- driving

    def read(self, text, committed=True):
        for lineno, raw in enumerate(text_lines(text), 1):
            self.feed(lineno, raw)
        for lineno, text, name in self.imports:
            if ("vrf", name) not in self.res.instances:
                self.res.refuse(
                    lineno,
                    text,
                    "import vrf of a VRF without a BGP instance in the file "
                    "(classic makes one, the model needs it written)",
                )
        if committed:
            self._check_leaks()
            self._check_ranges()
        return self.res

    def _check_ranges(self):
        """Refuse the listen ranges a model bgpd refuses at the commit: a
        group that cannot make a dynamic neighbor, and ranges of the base
        instance and the views that overlap (they share the default VRF's
        listening socket)."""
        shared = []
        for inst in self.res.instances.values():
            for net, (name, lineno, text) in inst.ranges.items():
                group = inst.groups.get(name)
                reasons = []
                if group is None:
                    reasons.append("peer-group %s is removed" % name)
                else:
                    if "remote-as" not in group.leaves:
                        reasons.append(RANGE_NO_REMOTE_AS)
                    if "bind-interface" in group.leaves.get("transport", {}):
                        reasons.append(RANGE_BIND_INTERFACE)
                    if not {f for f in group.active if inst.has_family(f)}:
                        reasons.append(RANGE_NO_FAMILY)
                for reason in reasons:
                    self.res.refuse(lineno, text, reason)
                if inst.kind != "vrf":
                    for other, owner in shared:
                        if owner is not inst and other.version == net.version:
                            if net.overlaps(other):
                                self.res.refuse(lineno, text, RANGE_SHARED)
                                break
                    shared.append((net, inst))

    def _check_leaks(self):
        """Refuse the leaking a model bgpd refuses at the commit
        (bgpd/bgp_model.h, the refusals of the leaking): the states classic
        keeps without effect or with implicit null, a tenant without the
        base instance, an RD or a manual label of two instances."""
        rds, labels = {}, {}
        for lineno, text, inst, family, way in self.leaks:
            tree = inst.af.get(family, {}).get("vpn-leaking", {})
            if not tree.get("import-from-vpn" if way == "import" else "export-to-vpn"):
                continue
            reasons = []
            if inst.kind == "vrf" and ("base", None) not in self.res.instances:
                reasons.append(LEAK_NO_BASE)
            if way == "import" and not tree.get("import-route-target"):
                reasons.append(LEAK_IMPORT_NO_RT)
            if way == "export":
                if "export-route-distinguisher" not in tree:
                    reasons.append(LEAK_NO_RD)
                else:
                    rd = json.dumps(tree["export-route-distinguisher"], sort_keys=True)
                    if rds.setdefault(rd, inst) is not inst:
                        reasons.append(LEAK_SHARED_RD)
                if not tree.get("export-route-target"):
                    reasons.append(LEAK_NO_RT)
                label = tree.get("export-label")
                if label is None:
                    reasons.append(LEAK_NO_LABEL)
                elif label != "auto" and labels.setdefault(label, inst) is not inst:
                    reasons.append(LEAK_SHARED_LABEL)
            for reason in reasons:
                self.res.refuse(lineno, text, reason)

    def feed(self, lineno, raw):
        text = raw.strip()
        self.line = (lineno, text)
        if self.inst is None and not self.broken:
            self._top(lineno, raw, text)
            return
        if not text or text[0] in "!#":
            if text:
                self.res.comments_dropped += 1
            return
        if POLICY_TOP.match(text):
            # no instance or family takes it: vtysh goes up to the top
            self._leave()
            self._top(lineno, raw, text)
            return
        words = text.split()
        first = words[1] if words[0] == "no" and len(words) > 1 else words[0]
        if self.sink:
            # the lines of a block whose opening line was refused
            if first == "exit":
                self.res.bgp_lines += 1
                self.sink = False
                return
            if first in ("exit-address-family", "address-family") or (
                first in TOP_WORDS and first not in BGP_WORDS
            ):
                self.sink = False
            else:
                self.res.bgp_lines += 1
                self.res.refuse(lineno, text, "inside a refused block", True)
                return
        if first in ("exit", "quit"):
            self.res.bgp_lines += 1
            if self.family:
                self.family = None
            else:
                self._leave()
            return
        if first == "route-map" and len(words) > 1 and "vpn" in words[1:3]:
            first = "route-map vpn"
        if first in BGP_WORDS or first == "route-map vpn":
            self.res.bgp_lines += 1
            if self.broken:
                self.res.refuse(lineno, text, "inside a refused router bgp", True)
                return
            try:
                self._bgp(words, lineno)
            except Refused as err:
                self.res.refuse(lineno, text, err.reason)
            except ValueError as err:
                self.res.refuse(
                    lineno, text, "a value the model does not take: %s" % err
                )
            return
        if first in TOP_WORDS:
            self._leave()
            self._top(lineno, raw, text)
            return
        self.res.bgp_lines += 1
        self.res.refuse(
            lineno, text, "a line in router bgp the converter does not know"
        )

    def _leave(self):
        self.inst = None
        self.family = None
        self.broken = False
        self.sink = False

    # ----------------------------------------------------------- top level

    def _frr(self, lineno, text):
        """The lines no daemon takes (frr_line()): the profile becomes the
        leaf of frr-defaults, the rest is dropped with a note. False for
        every other line."""
        line = frr_line(text)
        if line is None:
            return False
        self.res.frr_lines += 1
        profile, note, refusal = line
        if note:
            self.res.notes.append("%d: %s: %s" % (lineno, text, note))
        if refusal:
            self.res.refuse(lineno, text, refusal)
        if profile == "datacenter":
            self.res.profile = profile
            self.res.profile_line = (lineno, text)
        elif profile == "traditional":
            self.res.profile = None
            self.res.profile_line = None
        return True

    def _top(self, lineno, raw, text):
        words = text.split()
        if self._frr(lineno, text):
            return
        if words[:2] == ["router", "bgp"]:
            self.res.bgp_lines += 1
            self.interface = None
            try:
                self.inst = self._instance(words[2:], lineno)
            except Refused as err:
                self.res.refuse(lineno, text, err.reason)
                self.broken = True
            return
        if words[:3] == ["no", "router", "bgp"]:
            self.res.bgp_lines += 1
            self.res.refuse(
                lineno, text, "an instance removed in a start configuration"
            )
            return
        if words and words[0] in ("interface", "int") and len(words) > 1:
            self.interface = words[1]
        elif words and words[0] in BLOCK_WORDS:
            self.interface = None
        if text in ("mpls bgp forwarding", "mpls bgp l3vpn-multi-domain-switching"):
            self.res.bgp_lines += 1
            if not self.interface:
                self.res.refuse(lineno, text, "mpls bgp outside an interface")
                return
            if text.endswith("switching"):
                self.res.refuse(lineno, text, MULTI_DOMAIN_REASON)
                return
            leaf = (
                "mpls-forwarding"
                if text.endswith("forwarding")
                else "l3vpn-multi-domain-switching"
            )
            self.res.interfaces.setdefault(self.interface, {})[leaf] = True
            return
        if POLICY_TOP.match(text):
            self.res.kept.append((lineno, raw))
            return
        if words and (
            words[0] == "bgp" or words[:2] in (["no", "bgp"], ["dump", "bgp"])
        ):
            self.res.bgp_lines += 1
            try:
                self._global(words)
            except Refused as err:
                self.res.refuse(lineno, text, err.reason)
            except ValueError as err:
                self.res.refuse(
                    lineno, text, "a value the model does not take: %s" % err
                )
            return
        self.res.kept.append((lineno, raw))

    def _global(self, words):
        """A top-level line of bgpd: all-instances in the model."""
        neg = words[0] == "no"
        if neg:
            words = words[1:]
        text = " ".join(words)
        if text in GLOBAL_BOOL:
            leaf, yes, no = GLOBAL_BOOL[text]
            value = no if neg else yes
            if value is None:
                raise Refused("no form of %s" % text)
            put(self.res.all_instances, leaf, value)
            return
        if neg:
            raise Refused("no form in a start configuration: %s" % text)
        if text.startswith("bgp route-map delay-timer "):
            raise Refused(DELAY_TIMER_REASON)
        if text.startswith("dump bgp "):
            kind, leaves = _mrt_dump(words)
            # a later line of the kind replaces the earlier one, as in bgpd
            self.res.all_instances.get("mrt-dump", {}).pop(kind, None)
            for leaf, value in leaves:
                put(self.res.all_instances, leaf, value)
            return
        for pattern, func in GLOBAL:
            m = re.fullmatch(pattern, text)
            if m:
                for leaf, value in func(m):
                    put(self.res.all_instances, leaf, value)
                return
        raise Refused("a top-level bgp line the converter does not map yet")

    def _instance(self, words, lineno):
        kind, name = "base", None
        asn = None
        rest = list(words)
        if rest and rest[0] not in ("vrf", "view"):
            asn = parse_asn(rest.pop(0))
        if rest[:1] in (["vrf"], ["view"]) and len(rest) >= 2:
            kind, name = rest[0], rest[1]
            rest = rest[2:]
            if kind == "vrf" and name == "default":
                kind, name = "base", None
        notation = None
        if rest[:1] == ["as-notation"] and len(rest) == 2:
            notation = {"plain": "plain", "dot": "dot", "dot+": "dot-plus"}.get(rest[1])
            if notation is None:
                raise Refused("as-notation %s" % rest[1])
            rest = []
        if rest:
            raise Refused("router bgp option %s" % " ".join(rest))
        key = (kind, name)
        inst = self.res.instances.get(key)
        if inst is None:
            if asn is None:
                raise Refused("router bgp without an AS for a new instance")
            inst = Instance(kind, name, asn, lineno)
            self.res.instances[key] = inst
        elif asn is not None and asn != inst.asn:
            raise Refused("instance entered again with another AS")
        if notation and notation != "plain":
            inst.leaves["as-notation"] = notation
        return inst

    # ------------------------------------------------------------ instance

    def _bgp(self, words, lineno):
        neg = words[0] == "no"
        if neg:
            words = words[1:]
        words = full_keywords(words)
        text = " ".join(words)
        first = words[0]
        if first == "address-family":
            if neg:
                raise Refused("a family removed in a start configuration")
            self.family = None
            self.sink = True
            self.family = self._family(words[1:])
            self.sink = False
            return
        if first == "exit-address-family":
            self.family = None
            return
        if first == "neighbor":
            self._neighbor(words[1:], neg, lineno, text)
            return
        if words[:2] == ["bgp", "listen"]:
            self._listen(words[2:], neg, text)
            return
        for pattern, reason, block in INSTANCE_REFUSED:
            if re.fullmatch(pattern, text):
                self.sink = block
                raise Refused(reason)
        if text in INSTANCE_BOOL:
            leaf, yes, no = INSTANCE_BOOL[text]
            value = no if neg else yes
            if value is None:
                raise Refused("no form of %s" % text)
            self._at_creation(leaf)
            put(self.inst.leaves, leaf, value)
            return
        if text == "bgp retain route-target all":
            family = self._cur_family()
            if family not in ("ipv4-vpn", "ipv6-vpn"):
                raise Refused("%s in family %s" % (text, family))
            self._af_leaves([("retain-all-vpn-routes", not neg)])
            return
        m = re.fullmatch(
            r"distribute bgp-fabric-link-state(?: instance-id (\S+))?", text
        )
        if m:
            family = self._cur_family()
            if family != "link-state":
                raise Refused("%s in family %s" % (text, family))
            fabric = {"enabled": not neg}
            if m.group(1) and not neg:
                # a uint64 is a string in YANG's JSON (RFC 7951 section 6.1)
                fabric["instance-id"] = str(parse_int(m.group(1), 0, 2**64 - 1))
            self._af_leaves([("distribute-fabric-topology", fabric)])
            return
        m = re.fullmatch(r"bgp default (\S+)", text)
        if m and m.group(1) in DEFAULT_WORDS:
            family = m.group(1)
            if not self.inst.has_family(family):
                raise Refused("family %s in a VRF instance" % family)
            if neg:
                self.inst.default_af.discard(family)
            else:
                self.inst.default_af.add(family)
            return
        if neg:
            raise Refused("no form in a start configuration: %s" % text)
        if (
            first == "bgp"
            and len(words) > 1
            and words[1] == "confederation"
            and words[2:3] == ["peers"]
        ):
            members = self.inst.leaves.setdefault("confederation", {}).setdefault(
                "member-as", []
            )
            for word in words[3:]:
                asn = parse_asn(word)
                if asn not in members:
                    members.append(asn)
            return
        for pattern, func in INSTANCE:
            m = re.fullmatch(pattern, text)
            if m:
                for leaf, value in func(m):
                    self._at_creation(leaf)
                    put(self.inst.leaves, leaf, value)
                return
        self._instance_af(words, text)

    def _listen(self, words, neg, text):
        """bgp listen range P peer-group G, bgp listen limit N."""
        if neg:
            raise Refused("no form in a start configuration: %s" % text)
        if len(words) == 2 and words[0] == "limit":
            put(
                self.inst.leaves,
                "dynamic-neighbors/maximum",
                parse_int(words[1], 1, 65535),
            )
            return
        if len(words) == 4 and words[0] == "range" and words[2] == "peer-group":
            try:
                net = ipaddress.ip_network(words[1], strict=False)
            except ValueError:
                raise Refused("%s is no prefix" % words[1])
            group = self._group(words[3])
            if net.version == 6:
                if net.subnet_of(ipaddress.ip_network("fe80::/10")):
                    raise Refused(RANGE_LINK_LOCAL)
                if net.subnet_of(ipaddress.ip_network("::ffff:0:0/96")):
                    raise Refused(RANGE_MAPPED)
            known = self.inst.ranges.get(net)
            if known is not None and known[0] == group.key:
                return
            for other in self.inst.ranges:
                if other.version == net.version and net.overlaps(other):
                    raise Refused(RANGE_OVERLAP)
            self.inst.ranges[net] = (group.key, self.line[0], text)
            return
        raise Refused("no rule for this form")

    def _at_creation(self, leaf):
        """Classic gives the capability defaults to a peer when it is made
        (peer_create()), the model to every peer: equal only while no peer
        is made before the line."""
        if leaf.startswith("neighbor-defaults/capability/") and (
            self.inst.peers or self.inst.groups
        ):
            raise Refused(
                "a capability default after peers are made (classic gives it "
                "only to later peers)"
            )

    def _family(self, words):
        words = list(words)
        if len(words) == 2:
            full = [w for w in SAFI_WORDS if w.startswith(words[1])]
            if len(full) == 1:
                words[1] = full[0]
        family = FAMILIES.get(tuple(words))
        if family is None:
            raise Refused("address-family %s" % " ".join(words))
        if family == "l2vpn-evpn":
            raise Refused("EVPN: lives in frr-services, not converted")
        if not self.inst.has_family(family):
            raise Refused("family %s in a VRF instance" % family)
        return family

    def _cur_family(self):
        return self.family or "ipv4-unicast"

    def _af_tree(self):
        return self.inst.af.setdefault(self._cur_family(), {})

    def _af_leaves(self, leaves):
        tree = self._af_tree()
        for leaf, value in leaves:
            put(tree, leaf, value)

    def _instance_af(self, words, text):
        family = self._cur_family()
        first = words[0]
        if text.startswith("bgp route-map delay-timer "):
            raise Refused(DELAY_TIMER_REASON)
        if (
            first not in ("network", "aggregate-address", "redistribute", "table-map")
            and not text.startswith(("route-map vpn ", "import vrf route-map "))
            and re.search(r"\broute-map\b|\bsuppress-map\b", text)
        ) or (first == "distance" and len(words) == 4 and words[1] != "bgp"):
            raise Refused(POLICY_REASON)
        if text == "nexthop prefer-global":
            if family not in ("ipv6-unicast", "ipv6-multicast"):
                raise Refused("%s in family %s" % (text, family))
            self._af_leaves([("prefer-global-next-hop", True)])
            return
        if first == "local-install":
            if len(words) != 2 or family not in _FLOWSPEC:
                raise Refused("%s in family %s" % (text, family))
            names = self._af_tree().setdefault("install-interface", [])
            if words[1] not in names:
                names.append(words[1])
            return
        if first == "table-map":
            if len(words) != 2 or family not in RIB_MAP_FAMILIES:
                raise Refused(POLICY_REASON)
            self._af_leaves([("rib-route-map", words[1])])
            self._ref("route-map", words[1], "bgp-rib")
            return
        if first == "route-map":
            m = re.fullmatch(r"route-map vpn (import|export) (\S+)", text)
            if not m or family not in UNICAST:
                raise Refused(POLICY_REASON)
            if self.inst.kind == "view":
                raise Refused(VIEW_REASON)
            tree = self._af_tree().setdefault("vpn-leaking", {})
            tree[m[1] + "-route-map"] = m[2]
            self._ref("route-map", m[2], "bgp-leak")
            return
        if self.inst.kind == "view" and (
            first in VIEW_REFUSED
            or (first == "network" and family in ("ipv4-vpn", "ipv6-vpn"))
        ):
            raise Refused(VIEW_REASON)
        if first == "network":
            self._network(words[1:], family)
            return
        if first == "redistribute":
            self._redistribute(words[1:], family)
            return
        if first == "aggregate-address":
            self._aggregate(words[1:], family)
            return
        m = re.fullmatch(r"maximum-paths( ibgp)? (\d+)( equal-cluster-length)?", text)
        if m:
            if family not in ROUTES:
                raise Refused("maximum-paths in family %s" % family)
            if m.group(1):
                leaves = [("maximum-paths/ibgp", int(m.group(2)))]
                if m.group(3):
                    leaves.append(("maximum-paths/ibgp-equal-cluster-length", True))
            elif m.group(3):
                raise Refused("equal-cluster-length without ibgp")
            else:
                leaves = [("maximum-paths/ebgp", int(m.group(2)))]
            self._af_leaves(leaves)
            return
        m = re.fullmatch(r"bgp dampening((?: \d+)*)", text)
        if m:
            if family not in ROUTES:
                raise Refused("dampening in family %s" % family)
            self._af_leaves(_dampening(m))
            return
        m = re.fullmatch(r"distance bgp (\d+) (\d+) (\d+)", text)
        if m:
            self._af_leaves(
                [
                    ("distance/external", int(m.group(1))),
                    ("distance/internal", int(m.group(2))),
                    ("distance/local", int(m.group(3))),
                ]
            )
            return
        if first in ("import", "export", "rd", "rt", "label", "nexthop"):
            self._vpn_leaking(words, text, family)
            return
        raise Refused("no rule for this form")

    def _network(self, words, family):
        if family in ("ipv4-vpn", "ipv6-vpn"):
            self._network_rd(words, family)
            return
        if family not in ROUTES:
            raise Refused("network in family %s" % family)
        if not words:
            raise Refused("network without a prefix")
        entry = {"prefix": parse_prefix(words[0], family)}
        rest = words[1:]
        while rest:
            word = rest.pop(0)
            if word == "label-index" and rest:
                entry["label-index"] = parse_int(rest.pop(0), 0, 1048560)
            elif word == "backdoor":
                entry["backdoor"] = True
            elif word == "route-map" and rest:
                entry["route-map"] = rest.pop(0)
                self._ref("route-map", entry["route-map"], "bgp-network")
            else:
                raise Refused("network option %s" % word)
        self._af_tree().setdefault("network", []).append(entry)

    def _network_rd(self, words, family):
        m = re.fullmatch(
            r"(\S+) rd (\S+) (?:label|tag) (\d+)(?: route-map (\S+))?", " ".join(words)
        )
        if not m:
            raise Refused("network in family %s without rd and label" % family)
        prefix = parse_prefix(m.group(1), family.replace("-vpn", "-unicast"))
        case, admin, num = parse_admin(m.group(2))
        entry = {
            "administrator": admin,
            "assigned-number": num,
            "prefix": prefix,
            "label": parse_int(m.group(3), 0, 1048575),
        }
        if m.group(4):
            entry["route-map"] = m.group(4)
            self._ref("route-map", entry["route-map"], "bgp-network")
        lst = self._af_tree().setdefault("network", {}).setdefault("rd-" + case, [])
        lst.append(entry)

    def _redistribute(self, words, family):
        if family not in UNICAST:
            raise Refused("redistribute in family %s" % family)
        if not words:
            raise Refused("redistribute without a protocol")
        proto, rest = words[0], words[1:]
        v6 = family == "ipv6-unicast"
        if proto in ("table", "table-direct") or (
            proto == "ospf" and rest[:1] and rest[0].isdigit()
        ):
            if not rest:
                raise Refused("redistribute %s without a number" % proto)
            number = int(rest.pop(0))
            if proto == "ospf":
                lst, entry = "redistribute-ospf-instance", {"instance": number}
            else:
                lst, entry = "redistribute-" + proto, {"table-id": number}
        else:
            if (
                proto not in REDIST
                or (v6 and proto in REDIST_V4_ONLY)
                or (not v6 and proto in REDIST_V6_ONLY)
            ):
                raise Refused("redistribute %s in family %s" % (proto, family))
            lst, entry = "redistribute", {"protocol": REDIST[proto]}
        while len(rest) >= 2 and rest[0] in ("metric", "route-map"):
            word, value = rest.pop(0), rest.pop(0)
            if word in entry:
                raise Refused("redistribute option %s twice" % word)
            if word == "metric":
                entry["metric"] = parse_int(value, 0, 4294967295)
            else:
                entry["route-map"] = value
                self._ref("route-map", value, "bgp-redistribute")
        if rest:
            raise Refused("redistribute option %s" % " ".join(rest))
        self._af_tree().setdefault(lst, []).append(entry)

    def _aggregate(self, words, family):
        if family not in ROUTES:
            raise Refused("aggregate-address in family %s" % family)
        if not words:
            raise Refused("aggregate-address without a prefix")
        entry = {"prefix": parse_prefix(words[0], family)}
        rest = words[1:]
        while rest:
            word = rest.pop(0)
            if word == "as-set":
                entry["as-set"] = True
            elif word == "summary-only":
                entry["summary-only"] = True
            elif word == "matching-MED-only":
                entry["matching-med-only"] = True
            elif word == "origin" and rest and rest[0] in ("igp", "egp", "incomplete"):
                entry["origin"] = rest.pop(0)
            elif word in ("route-map", "suppress-map") and rest:
                if family == "ipv6-multicast":
                    raise Refused(POLICY_REASON)
                leaf = "route-map" if word == "route-map" else "suppress-route-map"
                entry[leaf] = rest.pop(0)
                self._ref(
                    "route-map",
                    entry[leaf],
                    "bgp-aggregate" if word == "route-map" else "bgp-suppress",
                )
            else:
                raise Refused("aggregate-address option %s" % word)
        self._af_tree().setdefault("aggregate", []).append(entry)

    def _vpn_leaking(self, words, text, family):
        if family not in UNICAST:
            raise Refused("%s in family %s" % (words[0], family))
        tree = self._af_tree().setdefault("vpn-leaking", {})
        if text in ("import vpn", "export vpn"):
            tree["import-from-vpn" if words[0] == "import" else "export-to-vpn"] = True
            self.leaks.append(self.line + (self.inst, family, words[0]))
            return
        m = re.fullmatch(r"import vrf route-map (\S+)", text)
        if m:
            # classic keeps one map for this and route-map vpn import
            tree["import-route-map"] = m[1]
            self._ref("route-map", m[1], "bgp-leak")
            return
        m = re.fullmatch(r"import vrf (\S+)", text)
        if m:
            # the vrf entry of the instance: default for the base instance
            name = m.group(1)
            if name != model.DEFAULT_VRF:
                self.imports.append(self.line + (name,))
            lst = tree.setdefault("import-from-instance", [])
            if {"instance": name} not in lst:
                lst.append({"instance": name})
            return
        m = re.fullmatch(r"rd vpn export (\S+)", text)
        if m:
            tree["export-route-distinguisher"] = _rd(m.group(1))
            return
        m = re.fullmatch(r"rt vpn (import|export|both)((?: \S+)+)", text)
        if m:
            dirs = ["import", "export"] if m.group(1) == "both" else [m.group(1)]
            for word in m.group(2).split():
                case, entry = _rt(word)
                for d in dirs:
                    lst = tree.setdefault(d + "-route-target", {}).setdefault(case, [])
                    if entry not in lst:
                        lst.append(dict(entry))
            return
        m = re.fullmatch(r"label vpn export (\d+|auto)", text)
        if m:
            label = m.group(1)
            tree["export-label"] = (
                "auto" if label == "auto" else parse_int(label, 16, 1048575)
            )
            return
        if text == "label vpn export allocation-mode per-nexthop":
            raise Refused(PER_NEXT_HOP_REASON)
        m = re.fullmatch(r"nexthop vpn export (\S+)", text)
        if m and is_address(m.group(1)):
            tree["export-next-hop"] = m.group(1)
            return
        raise Refused("no rule for this form")

    # ----------------------------------------------------------- neighbors

    def _peer(self, key):
        """The peer-group, neighbor or interface neighbor named key."""
        return self.inst.groups.get(key) or self.inst.peers.get(key)

    def _new_peer(self, kind, key, lineno, group=None):
        peer = Peer(kind, key, lineno)
        if group is not None:
            self._bind(peer, group)
        else:
            peer.active = set(self.inst.default_af)
        if kind == "peer-group":
            self.inst.groups[key] = peer
        else:
            self.inst.peers[key] = peer
        return peer

    def _bind(self, peer, group):
        """Classic peer_group_bind(): the member takes the group's
        families and leaves the others."""
        if peer.group not in (None, group.key):
            raise Refused("a neighbor moved to another peer-group")
        peer.group = group.key
        peer.active = set(group.active)

    def _group(self, name):
        group = self.inst.groups.get(name)
        if group is None:
            raise Refused("peer-group %s is not defined before" % name)
        return group

    def _neighbor(self, words, neg, lineno, text):
        if len(words) < 2:
            raise Refused("neighbor without a setting")
        key, rest = words[0], words[1:]
        setting = " ".join(rest)
        address = is_address(key)
        if address:
            # one neighbor however its address is spelled
            key = str(ipaddress.ip_address(key))
        elif "%" in key:
            raise Refused("a neighbor address with a zone")
        if neg:
            self._neighbor_no(key, setting)
            return
        if setting == "peer-group":
            if address:
                raise Refused("an address cannot be a peer-group")
            if self._peer(key):
                raise Refused("%s is defined twice" % key)
            self._new_peer("peer-group", key, lineno)
            return
        m = re.fullmatch(
            r"interface(?: (v6only))?(?: (remote-as|peer-group) (\S+))?", setting
        )
        if m and not address:
            if key in self.inst.groups:
                raise Refused("%s is a peer-group" % key)
            peer = self.inst.peers.get(key)
            if peer is None:
                if self.inst.kind == "view":
                    raise Refused("interface neighbors in a view")
                group = self._group(m.group(3)) if m.group(2) == "peer-group" else None
                peer = self._new_peer("interface-neighbor", key, lineno, group)
            elif peer.kind != "interface-neighbor":
                raise Refused("%s is not an interface neighbor" % key)
            elif m.group(2) == "peer-group":
                self._bind(peer, self._group(m.group(3)))
            if m.group(1):
                peer.leaves["ipv6-only"] = True
            if m.group(2) == "remote-as":
                peer.leaves["remote-as"] = parse_remote_as(m.group(3))
            return
        m = re.fullmatch(r"remote-as (\S+)", setting)
        if m:
            value = parse_remote_as(m.group(1))
            peer = self._peer(key)
            if peer is None:
                if not address:
                    raise Refused(
                        "remote-as for %s, which is no peer-group or interface" % key
                    )
                peer = self._new_peer("neighbor", key, lineno)
            peer.leaves["remote-as"] = value
            return
        m = re.fullmatch(r"peer-group (\S+)", setting)
        if m:
            group = self._group(m.group(1))
            peer = self._peer(key)
            if peer is None:
                if not address:
                    raise Refused("%s is no neighbor" % key)
                self._new_peer("neighbor", key, lineno, group)
            elif peer.kind == "peer-group":
                raise Refused("a peer-group in a peer-group")
            else:
                self._bind(peer, group)
            return
        peer = self._peer(key)
        if peer is None:
            raise Refused(
                "a neighbor setting before its remote-as or peer-group (classic refuses the line)"
            )
        m = re.fullmatch(r"interface (\S+)", setting)
        if m and address:
            put(peer.leaves, "transport/bind-interface", m.group(1))
            return
        if setting == "activate":
            self._activate(peer, True)
            return
        m = re.fullmatch(r"allowas-in(?: route-map (\S+))?(?: (\S+))?", setting)
        if m:
            self._allowas_in(peer, m[1], m[2])
            return
        if self._neighbor_binding(peer, setting):
            return
        if PEER_AF_POLICY.match(setting):
            raise Refused(POLICY_REASON)
        if re.fullmatch(r"encapsulation-(srv6|srv6-relax|mpls)", setting):
            raise Refused(SRV6_REASON)
        for pattern, func in SESSION:
            m = re.fullmatch(pattern, setting)
            if m:
                for leaf, value in func(m):
                    put(peer.leaves, leaf, value)
                return
        for pattern, func in PEER_AF:
            m = re.fullmatch(pattern, setting)
            if m:
                family = self._cur_family()
                leaves = func(m)
                for leaf, value in leaves:
                    allowed = PEER_AF_FAMILIES.get(leaf.split("/")[0])
                    if allowed is not None and family not in allowed:
                        raise Refused("%s in family %s" % (leaf, family))
                tree = peer.af.setdefault(family, {})
                for leaf, value in leaves:
                    put(tree, leaf, value)
                return
        raise Refused("no rule for this form")

    def _ref(self, kind, key, context=None):
        """Record a name the BGP binds, at the line being read."""
        self.res.refs.append(self.line[:2] + (kind, key, context))

    def _neighbor_binding(self, peer, setting):
        """A binding of a neighbor's family that a model bgpd builds: set
        it, True. False for any other setting."""
        family = self._cur_family()
        word = setting.split()[0]
        if word not in NEIGHBOR_BINDING_FAMILIES or not PEER_AF_POLICY.match(setting):
            return False
        if family not in NEIGHBOR_BINDING_FAMILIES[word]:
            raise Refused(POLICY_REASON)
        af = "ipv6" if family.startswith("ipv6") else "ipv4"
        tree = peer.af.setdefault(family, {})
        m = re.fullmatch(
            r"(route-map|prefix-list|distribute-list|filter-list) (\S+) (in|out)",
            setting,
        )
        if m:
            leaf, kind, context = NEIGHBOR_BINDINGS[m[1]]
            direction = "import" if m[3] == "in" else "export"
            other = {"prefix-list": "access-list", "access-list": "prefix-list"}.get(
                kind
            )
            if other and "%s-%s" % (direction, other) in tree:
                raise Refused(
                    "a prefix-list and a distribute-list of one direction "
                    "(classic refuses the second)"
                )
            put(tree, leaf % direction, m[2])
            key = (af, m[2]) if kind in ("prefix-list", "access-list") else m[2]
            self._ref(kind, key, context and context % direction)
            return True
        m = re.fullmatch(r"unsuppress-map (\S+)", setting)
        if m:
            put(tree, "unsuppress-route-map", m[1])
            self._ref("route-map", m[1], "bgp-unsuppress")
            return True
        m = re.fullmatch(r"default-originate route-map (\S+)", setting)
        if m:
            put(tree, "default-originate/enabled", True)
            put(tree, "default-originate/route-map", m[1])
            self._ref("route-map", m[1], "bgp-default-originate")
            return True
        m = re.fullmatch(r"advertise-map (\S+) (exist|non-exist)-map (\S+)", setting)
        if m:
            put(tree, "conditional-advertisement/advertise-route-map", m[1])
            put(tree, "conditional-advertisement/condition", m[2])
            put(tree, "conditional-advertisement/condition-route-map", m[3])
            self._ref("route-map", m[1], "bgp-advertise")
            self._ref("route-map", m[3], "bgp-condition")
            return True
        return False

    def _allowas_in(self, peer, route_map, arg):
        """allowas-in [route-map NAME] [(1-10)|origin]: a line sets the
        number and the route-map, a line without a route-map takes the
        route-map away (bgp_neighbor_af_allowas_in_set())."""
        family = self._cur_family()
        if family not in PEER_AF_FAMILIES["allow-own-as"]:
            raise Refused("allow-own-as in family %s" % family)
        tree = peer.af.setdefault(family, {})
        for leaf, value in _allowas(arg):
            put(tree, leaf, value)
        if route_map is None:
            drop(tree, "allow-own-as-route-map")
            return
        put(tree, "allow-own-as-route-map", route_map)
        self._ref("route-map", route_map, "bgp-allow-own-as")

    def _neighbor_no(self, key, setting):
        peer = self._peer(key)
        if peer is None:
            raise Refused("no form for an unknown neighbor %s" % key)
        if setting == "activate":
            self._activate(peer, False)
            return
        if setting == "shutdown":
            peer.leaves["admin-state"] = "enable"
            return
        # A no form of a setting that only turns booleans on, as classic
        # peer_flag_modify(): a flag that is on by default is turned off,
        # an explicit false that wins over the group's value. Any other
        # flag loses the peer's own value: a member follows its group
        # again, a peer without a group falls back to the default.
        for table, family in ((SESSION, None), (PEER_AF, self._cur_family())):
            for pattern, func in table:
                m = re.fullmatch(pattern, setting)
                if not m:
                    continue
                leaves = func(m)
                if not all(isinstance(v, bool) for _, v in leaves):
                    raise Refused(
                        "no form in a start configuration: neighbor %s" % setting
                    )
                tree = peer.leaves if family is None else peer.af.setdefault(family, {})
                for leaf, value in leaves:
                    if _on_by_default(peer, leaf):
                        put(tree, leaf, not value)
                    else:
                        drop(tree, leaf)
                if family is not None and not tree:
                    del peer.af[family]
                return
        raise Refused("no form in a start configuration: neighbor %s" % setting)

    def _activate(self, peer, on):
        family = self._cur_family()
        if not self.inst.has_family(family):
            raise Refused("family %s in a VRF instance" % family)
        targets = [peer]
        if peer.kind == "peer-group":
            targets += [p for p in self.inst.peers.values() if p.group == peer.key]
        for target in targets:
            if on:
                target.active.add(family)
            else:
                target.active.discard(family)


def read(text, committed=True):
    """Read a configuration file's classic text, the lines before its YANG
    section: a Result. committed: the text is a state a model bgpd gets
    committed, so the rules it checks at the commit across instances apply
    too (a hypothetical state is read without)."""
    return Reader().read(text, committed)
