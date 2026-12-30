# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The BGP input of create_router_bgp() (lib/bgp.py) as model data, for a
bgpd started with --model.

For one router, edits() reads the same input dict the classic helper
reads and gives what one commit changes: a merge document (the modules
frr-vrf, frr-services and frr-bgp, RFC 7951 JSON) of what the input sets, and the
nodes it takes away (the input's "delete" forms). The result is the model
state the classic lines of the helper leave: an input is read in the
helper's order, with the classic rules of the lines it would send (which
families a neighbor is in, which family a line lands in), without making
the lines.

Where an instance sits in the tree is place_instance() of
tools/bgp-convert/model.py, loaded from the tree by its path: the base
instance is the bgp of the vrf entry default, a VRF's instance the bgp
of the vrf entry of that name. Each vrf entry the edits change gets the
type its content asks (lib/vrf_types.py).

A key the model or this module does not build raises NotBuilt with the
reason. The classic helper stays the path for a suite that needs one.

load() commits one router's edits through mgmtd. What build=True builds
is kept per router in the router's log directory (BUILD_FILE) and
committed by load_builds(), after the text of load_config_to_routers().
The start reset_config_on_routers() goes back to is the router's running
configuration after that load, model data included.
"""

import copy
import importlib.util
import ipaddress
import json
import os
import sys

from lib import vrf_types
from lib.common_config import check_address_types, generate_ips, get_frr_ipv6_linklocal
from lib.topotest import frr_unicode

_TOOL = os.path.join(
    os.path.dirname(os.path.realpath(__file__)),
    "..",
    "..",
    "..",
    "tools",
    "bgp-convert",
    "model.py",
)


def _load_tool(name, path):
    """A file of the converter. It finds the others in its own directory."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    directory = os.path.dirname(path)
    sys.path.insert(0, directory)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(directory)
    return module


tool_model = _load_tool("bgp_convert_model", _TOOL)


def _load_classic():
    """The converter's classic.py, which imports model.py as model."""
    path = os.path.join(os.path.dirname(_TOOL), "classic.py")
    saved = sys.modules.get("model")
    sys.modules["model"] = tool_model
    try:
        module = _load_tool("bgp_convert_classic", path)
    finally:
        if saved is None:
            del sys.modules["model"]
        else:
            sys.modules["model"] = saved
    return module


tool_classic = _load_classic()

BUILD_FILE = "bgp_model_build.json"
BUILD_REMOVES_FILE = "bgp_model_build_removes.json"

# The families a neighbor is in when nothing says otherwise: classic's
# `bgp default ipv4-unicast`, which the helper never changes, and the
# model's default of neighbor-defaults.
DEFAULT_ACTIVE = {"ipv4-unicast"}

# The key leaves of a route-target list (frr-vpn-types
# extended-community-set): an entry's key is the tuple of their values.
_RT_KEY = ("global-admin", "local-admin")

# Keys of the lists a removal names an entry of: a leaf, or a tuple of
# leaves for a list with more than one key.
LIST_KEYS = {
    "frr-vrf:vrf": "name",
    "view": "name",
    "neighbor": "address",
    "interface-neighbor": "interface",
    "group": "name",
    "network": "prefix",
    "aggregate": "prefix",
    "redistribute": "protocol",
    "import-from-instance": "instance",
    "domain": "name",
    "as2": _RT_KEY,
    "ipv4": _RT_KEY,
    "as4": _RT_KEY,
}


def _entry_key(lst, entry):
    """The key of an entry of the list lst: a value, a tuple of values for
    a list keyed by more than one leaf, None for a list LIST_KEYS lacks."""
    key = LIST_KEYS.get(lst)
    if isinstance(key, tuple):
        return tuple(entry.get(k) for k in key)
    return entry.get(key) if key else None


# Unbuilt keys and why.
EVPN_OFF_REASON = (
    "advertise-all-vni False: the model turns EVPN off only by removing the"
    " domain, which the tenants' EVPN settings name"
)
EVPN_VRF_REASON = "advertise-all-vni of a VRF instance: classic refuses it too"
EVPN_NEIGHBOR_REASON = (
    "l2vpn evpn neighbor %s: activate, deactivate, next_hop_self and"
    " route_maps are built"
)
# The keys of an l2vpn evpn neighbor the classic helper reads.
EVPN_PEER_KEYS = {"next_hop_self", "route_maps"}
RD_RT_REASON = "%s: %s"

# The EVPN domain the helper declares where the router has none: a node
# has at most one (frr-services). Its underlay is the vrf entry default.
EVPN_DOMAIN = "evpn"
VRF_LIST = "frr-vrf:vrf"
SERVICES = "frr-services:services"
# The block of a vrf entry that holds its tenant's EVPN.
TENANT = "frr-services:l3vpn"
# What the tenant's EVPN holds of a VRF's BGP instance (its L3VNI is
# zebra's VNI of the VRF).
TENANT_EVPN_KEYS = ("ip-prefix-routes", "rd", "route-target")
CONNECTED_REASON = (
    "disable_connected_check: the helper sends 'True disable-connected-check',"
    " which classic refuses too"
)
REPLACE_AS_REASON = (
    "local_asn replace_as without no_prepend: classic takes replace-as only"
    " after no-prepend"
)
NO_AS_REASON = "no AS for the neighbor in the topology"
OPTION_REASON = "a value of %s the converter does not take: %s"

# `bgp bestpath as-path WORD` (classic.INSTANCE_BOOL, classic.INSTANCE):
# leaf, value, value of the no form (None: the no form removes the leaf).
BESTPATH = {
    "ignore": ("best-path/compare-as-path-length", False, True),
    "confed": ("best-path/include-confederation-in-as-path-length", True, False),
    "multipath-relax": ("best-path/multipath/allow-different-neighbor-as", True, None),
}

# `redistribute` protocols (classic.REDIST) per family.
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

# Peer capabilities of `neighbor X capability WORD` (classic.SESSION).
CAPABILITY = {
    "dynamic": "capability/dynamic",
    "extended-nexthop": "capability/extended-next-hop",
    "software-version": "capability/software-version",
    "link-local": "capability/link-local-next-hop",
    "fqdn": "capability/hostname",
}

# `bgp graceful-restart TIMER N` (classic.INSTANCE).
GR_TIMERS = {
    "restart-time": "graceful-restart/restart-time",
    "stalepath-time": "graceful-restart/stale-path-time",
    "select-defer-time": "graceful-restart/select-defer-time",
    "rib-stale-time": "graceful-restart/rib-stale-time",
}

# The kinds of `send-community KIND` (classic._send_community).
COMMUNITY_KINDS = {
    "standard": ["standard"],
    "extended": ["extended"],
    "large": ["large"],
    "both": ["standard", "extended"],
    "all": ["standard", "extended", "large"],
}

# Peer leaves classic has on by default: their no form is an explicit
# false (classic.ON_BY_DEFAULT).
ON_BY_DEFAULT = {
    "send-community/standard",
    "send-community/extended",
    "send-community/large",
}


class NotBuilt(Exception):
    """An input key this module does not build: key and reason."""

    def __init__(self, key, reason):
        super().__init__("%s: %s" % (key, reason))
        self.key = key
        self.reason = reason


def _put(tree, path, value):
    keys = path.split("/")
    for key in keys[:-1]:
        tree = tree.setdefault(key, {})
    tree[keys[-1]] = value


def _drop(tree, path):
    keys = path.split("/")
    if len(keys) > 1:
        sub = tree.get(keys[0])
        if isinstance(sub, dict):
            _drop(sub, "/".join(keys[1:]))
            if not sub:
                del tree[keys[0]]
        return
    tree.pop(keys[0], None)


def _asn(value):
    word = str(value)
    if "." in word:
        high, low = word.split(".")
        return int(high) * 65536 + int(low)
    return int(word)


def _rd(word):
    try:
        return tool_classic._rd(word)
    except tool_classic.Refused as err:
        raise NotBuilt("rd", RD_RT_REASON % ("rd", err.reason))


def _rt(word):
    try:
        return tool_classic._rt(word)
    except tool_classic.Refused as err:
        raise NotBuilt("route-target", RD_RT_REASON % ("route-target", err.reason))


def _remote_as(value):
    if str(value) in ("internal", "external", "auto"):
        return str(value)
    return _asn(value)


class _Peer:
    """A neighbor, interface neighbor or peer-group of one input. made:
    the input creates it (remote-as or group), else it only names one the
    router has. active: its families after the input, explicit: the
    admin-state leaves the input sets by name (activate, deactivate), which
    are written also where they equal what the peer inherits: the router
    may hold another value from an earlier input."""

    def __init__(self, kind, key, made):
        self.kind = kind
        self.key = key
        self.made = made
        self.group = None
        self.leaves = {}
        self.af = {}
        self.active = set(DEFAULT_ACTIVE)
        self.explicit = {}


class _Instance:
    """The edits of one instance: kind base or vrf, the leaves it sets,
    its peers, the nodes it removes (paths below the instance)."""

    def __init__(self, kind, name, asn):
        self.kind = kind
        self.name = name
        self.asn = asn
        self.leaves = {}
        self.af = {}
        self.peers = {}
        self.groups = {}
        self.removes = []
        self.removed = False
        self.deleted = set()
        self.family = None
        # the tenant's EVPN in the domain (the vrf entry's
        # frr-services:l3vpn/domain/evpn) and the
        # nodes below it the input takes away
        self.evpn = {}
        self.evpn_removes = []

    # ------------------------------------------------------------ peers

    def peer(self, key):
        key = _peer_key(key)
        found = self.groups.get(key) or self.peers.get(key)
        if found is None:
            found = _Peer(_kind(key), key, False)
            self.peers[key] = found
        return found

    def make(self, key, kind="neighbor", group=None):
        key = _peer_key(key)
        peer = self.peers.get(key)
        if peer is None or not peer.made:
            fresh = _Peer(kind, key, True)
            if peer is not None:
                fresh.leaves, fresh.af = peer.leaves, peer.af
                fresh.explicit = peer.explicit
            peer = fresh
            self.peers[key] = peer
        if group is not None:
            peer.group = group
            g = self.groups.get(group)
            if g is not None:
                peer.active = set(g.active)
        return peer

    def make_group(self, name):
        group = self.groups.get(name)
        if group is None:
            group = _Peer("peer-group", name, True)
            self.groups[name] = group
        return group

    def remove_peer(self, key):
        key = _peer_key(key)
        self.peers.pop(key, None)
        self.removes.append(((_list_of(_kind(key)), key),))

    def activate(self, peer, family, on):
        targets = [peer]
        if peer.kind == "peer-group":
            targets += [p for p in self.peers.values() if p.group == peer.key]
        for target in targets:
            if on:
                target.active.add(family)
            else:
                target.active.discard(family)
            if target is peer or not target.made:
                target.explicit[family] = "enable" if on else "disable"

    # ------------------------------------------------------------ leaves

    def cur(self):
        return self.family or "ipv4-unicast"

    def af_tree(self, family=None):
        return self.af.setdefault(family or self.cur(), {})

    def remove_leaf(self, path, tree, below=()):
        """Take the leaf at path away: from the merge, and from the
        router (a removal of the node)."""
        _drop(tree, path)
        node = tuple(below) + tuple((name, None) for name in path.split("/"))
        self.removes.append(node)

    def peer_remove(self, peer, path, family=None):
        below = [(_list_of(peer.kind), peer.key)]
        tree = peer.leaves
        if family is not None:
            below += [("address-family", None), (family, None)]
            tree = peer.af.setdefault(family, {})
        self.remove_leaf(path, tree, below)
        if family is not None and not peer.af[family]:
            del peer.af[family]

    def peer_bind(self, peer, leaf, name):
        """Bind one policy to peer in the family at hand, in the place of all that
        are bound: a merge alone puts it behind them. The tree of the family."""
        self.peer_remove(peer, leaf, self.cur())
        tree = peer.af.setdefault(self.cur(), {})
        tree[leaf] = [name]
        return tree

    def af_remove(self, family, lst, key):
        entries = self.af.get(family, {}).get(lst, [])
        entries[:] = [e for e in entries if _entry_key(lst, e) != key]
        self.removes.append(
            (("address-family", None), (family, None), (lst, key)),
        )

    def evpn_remove(self, path):
        """Take the node at path below the tenant's EVPN away."""
        _drop(self.evpn, path)
        self.evpn_removes.append(tuple((name, None) for name in path.split("/")))

    def af_remove_leaf(self, family, path):
        tree = self.af.setdefault(family, {})
        self.remove_leaf(path, tree, [("address-family", None), (family, None)])

    # ------------------------------------------------------------- tree

    def tree(self):
        """The merge document's subtree of the instance."""
        tree = {}
        if self.asn is not None:
            tree["autonomous-system"] = self.asn
        leaves = copy.deepcopy(self.leaves)
        if "router-id" in leaves:
            tree["router-id"] = leaves.pop("router-id")
        tree.update(leaves)
        groups = [self._peer_tree(g) for g in self.groups.values()]
        neighbors = []
        ifaces = []
        for peer in self.peers.values():
            entry = self._peer_tree(peer)
            if len(entry) == 1 and not peer.made:
                continue
            if peer.kind == "neighbor":
                neighbors.append(entry)
            else:
                ifaces.append(entry)
        if groups:
            tree["group"] = groups
        if neighbors:
            tree["neighbor"] = neighbors
        if ifaces:
            tree["interface-neighbor"] = ifaces
        afs = {}
        for family in _ordered(self.af):
            if self.af[family]:
                afs[family] = copy.deepcopy(self.af[family])
        if afs:
            tree["address-family"] = afs
        return tree

    def _admin(self, peer):
        """The admin-state leaves of a peer: where the families it is in
        differ from what it inherits (its group, or the default)."""
        if not peer.made:
            return dict(peer.explicit)
        inherited = DEFAULT_ACTIVE
        if peer.kind != "peer-group" and peer.group in self.groups:
            inherited = self.groups[peer.group].active
        admin = {
            f: ("enable" if f in peer.active else "disable")
            for f in peer.active | inherited
            if (f in peer.active) != (f in inherited)
        }
        admin.update(peer.explicit)
        return admin

    def _peer_tree(self, peer):
        entry = {_key_name(peer.kind): peer.key}
        if peer.group:
            entry["group"] = peer.group
        entry.update(copy.deepcopy(peer.leaves))
        admin = self._admin(peer)
        afs = {}
        for family in _ordered(set(peer.af) | set(admin)):
            tree = {}
            if family in admin:
                tree["admin-state"] = admin[family]
            tree.update(copy.deepcopy(peer.af.get(family, {})))
            if tree:
                afs[family] = tree
        if afs:
            entry["address-family"] = afs
        return entry


def _ordered(families):
    return [f for f in tool_model.FAMILY_ORDER if f in families]


def _peer_key(key):
    try:
        return str(ipaddress.ip_address(key))
    except ValueError:
        return key


def _kind(key):
    try:
        ipaddress.ip_address(key)
    except ValueError:
        return "interface-neighbor"
    return "neighbor"


def _list_of(kind):
    return {"peer-group": "group"}.get(kind, kind)


def _key_name(kind):
    return {"neighbor": "address", "interface-neighbor": "interface"}.get(kind, "name")


def _family(addr_type):
    return "%s-unicast" % addr_type


# --------------------------------------------------------------- reading


class _Reader:
    """Reads one router's input in the order of the classic helper."""

    def __init__(self, topo, router, tgen, build):
        self.topo = topo
        self.router = router
        self.tgen = tgen
        self.build = build
        self.instances = []
        # advertise-all-vni: the domain is declared
        self.domain = False

    def bgp(self, bgp_data):
        # without local_as a start skips the instance, as the classic
        # helper does, and a change names the instance the router has
        if "local_as" not in bgp_data and self.build:
            return
        vrf = bgp_data.get("vrf")
        kind, name = ("vrf", vrf) if vrf and vrf != "default" else ("base", None)
        asn = bgp_data.get("local_as")
        asn = _asn(asn) if asn not in (None, "") else None
        # one instance however often the input names it, as classic
        # enters the one `router bgp` again
        inst = None
        for old in self.instances:
            if (old.kind, old.name) == (kind, name) and not old.removed:
                inst = old
                self.instances.remove(old)
        if inst is None:
            inst = _Instance(kind, name, asn)
        self.instances.append(inst)
        if bgp_data.get("delete"):
            inst.removed = True
            return
        if "." in str(bgp_data.get("local_as", "")):
            # classic takes the notation of an AS written as asdot
            inst.leaves["as-notation"] = "dot"
        self.globals(inst, bgp_data)
        afs = bgp_data.get("address_family") or {}
        if any(afs.get(a, {}).get("unicast") for a in ("ipv4", "ipv6")):
            self.unicast(inst, bgp_data)
        if (afs.get("l2vpn") or {}).get("evpn"):
            self.evpn(inst, afs["l2vpn"]["evpn"])

    # ------------------------------------------------------------- evpn

    def evpn(self, inst, evpn):
        """`address-family l2vpn evpn` of the classic helper: the domain
        (advertise-all-vni), the tenant's EVPN in it and the neighbors'
        l2vpn-evpn family."""
        all_vni = evpn.get("advertise-all-vni")
        if all_vni is not None:
            if inst.kind != "base":
                raise NotBuilt("advertise-all-vni", EVPN_VRF_REASON)
            if not all_vni:
                raise NotBuilt("advertise-all-vni", EVPN_OFF_REASON)
            self.domain = True
        for addr_type, kinds in (evpn.get("advertise") or {}).items():
            if not isinstance(kinds, dict):
                continue
            for kind, value in kinds.items():
                if kind != "unicast":
                    raise NotBuilt("advertise", OPTION_REASON % ("advertise", kind))
                path = "ip-prefix-routes/%s" % addr_type
                value = value or {}
                if value.get("delete"):
                    inst.evpn_remove(path)
                    continue
                _put(inst.evpn, path + "/advertise", "enable")
                if value.get("route-map"):
                    leaf = path + "/export-policy"
                    inst.evpn_remove(leaf)
                    _put(inst.evpn, leaf, [value["route-map"]])
        for name, links in (evpn.get("neighbor") or {}).items():
            for addr_type, actions in links.items():
                for link, action in (actions or {}).items():
                    key = self.topo[name]["links"][link][addr_type].split("/")[0]
                    if action in ("activate", "deactivate"):
                        inst.activate(
                            inst.peer(key), "l2vpn-evpn", action == "activate"
                        )
                        continue
                    if not isinstance(action, dict) or set(action) - EVPN_PEER_KEYS:
                        raise NotBuilt("neighbor", EVPN_NEIGHBOR_REASON % action)
                    inst.family = "l2vpn-evpn"
                    self.peer_family(inst, inst.peer(key), action, addr_type)
                    inst.family = None
        if evpn.get("rd"):
            _put(inst.evpn, "rd", _rd(evpn["rd"]))
        if evpn.get("no rd"):
            inst.evpn_remove("rd")
        for kind, values in (evpn.get("route-target") or {}).items():
            sides = ["import", "export"] if kind == "both" else [kind]
            for entry in values:
                case, rt = _rt(entry["value"])
                for side in sides:
                    tree = inst.evpn.setdefault("route-target", {}).setdefault(side, {})
                    if entry.get("delete"):
                        key = _entry_key(case, rt)
                        tree[case] = [
                            e for e in tree.get(case, []) if _entry_key(case, e) != key
                        ]
                        if not tree[case]:
                            del tree[case]
                        inst.evpn_removes.append(
                            (("route-target", None), (side, None), (case, key))
                        )
                    else:
                        _add(tree, case, rt)
                    if not tree:
                        del inst.evpn["route-target"][side]
                if not inst.evpn["route-target"]:
                    del inst.evpn["route-target"]

    # ---------------------------------------------------------- globals

    def globals(self, inst, data):
        leaves = inst.leaves
        leaves["ebgp-requires-policy"] = False
        if data.get("del_router_id"):
            inst.remove_leaf("router-id", leaves)
        if data.get("router_id"):
            leaves["router-id"] = str(ipaddress.IPv4Address(data["router_id"]))
        leaves["log-neighbor-state-changes"] = True
        leaves["network-requires-rib-route"] = False
        for name, grp in (data.get("peer-group") or {}).items():
            group = inst.make_group(name)
            if grp.get("update-source"):
                _update_source(group.leaves, grp["update-source"])
            if grp.get("remote-as"):
                group.leaves["remote-as"] = _remote_as(grp["remote-as"])
            if grp.get("capability"):
                _capability(group, grp["capability"])
        bst = data.get("bestpath")
        if bst and "aspath" in bst:
            word = bst["aspath"]
            if word not in BESTPATH:
                raise NotBuilt("bestpath", OPTION_REASON % ("aspath", word))
            leaf, yes, no = BESTPATH[word]
            if "delete" in bst:
                if no is None:
                    inst.remove_leaf(leaf, leaves)
                else:
                    _put(leaves, leaf, no)
            else:
                _put(leaves, leaf, yes)
        if "graceful-restart" in data:
            self.graceful_restart(inst, data["graceful-restart"])
        med = data.get("bgp_always_compare_med")
        if med is True or med is False:
            _put(leaves, "best-path/med/always-compare", med)
        sets = data.get("bgp_accept_as_sets")
        if sets is True or sets is False:
            leaves["reject-as-sets"] = not sets

    def graceful_restart(self, inst, gr):
        leaves = inst.leaves
        for key, value in (
            ("graceful-restart", "restarter"),
            ("graceful-restart-disable", "disable"),
        ):
            if gr.get(key):
                _put(leaves, "graceful-restart/mode", value)
            elif gr.get(key) is False:
                inst.remove_leaf("graceful-restart/mode", leaves)
        pfs = gr.get("preserve-fw-state")
        if pfs is True or pfs is False:
            _put(leaves, "graceful-restart/preserve-forwarding-state", pfs)
        if gr.get("disable-eor"):
            _put(leaves, "graceful-restart/send-end-of-rib", False)
        elif gr.get("disable-eor") is False:
            inst.remove_leaf("graceful-restart/send-end-of-rib", leaves)
        timer = gr.get("timer") or {}
        delete = timer.get("delete", False)
        for name, value in timer.items():
            if name == "delete" or not value:
                continue
            if name not in GR_TIMERS:
                raise NotBuilt("timer", OPTION_REASON % ("timer", name))
            if delete:
                inst.remove_leaf(GR_TIMERS[name], leaves)
            else:
                _put(leaves, GR_TIMERS[name], int(value))

    # ---------------------------------------------------------- unicast

    def unicast(self, inst, data):
        afs = data["address_family"]
        for addr_type, addr_dict in afs.items():
            if not addr_dict or not check_address_types(addr_type):
                continue
            addr_data = addr_dict.get("unicast") or {}
            if addr_data:
                inst.family = _family(addr_type)
            family = inst.cur()
            self.networks(inst, family, addr_data)
            self.imports(inst, family, addr_data)
            self.maximum_paths(inst, family, addr_data)
            self.aggregates(inst, family, addr_data)
            self.redistribute(inst, family, addr_data)
            self.distance(inst, family, addr_data)
            if "neighbor" in addr_data:
                self.neighbors(inst, data, addr_type)
            if "default_originate" in addr_data:
                self.default_originate(inst, addr_data, addr_type)
        for addr_type, addr_dict in afs.items():
            if not addr_dict or not check_address_types(addr_type):
                continue
            if "neighbor" in (addr_dict.get("unicast") or {}):
                self.neighbor_families(inst, data, addr_type)
        inst.family = None

    def networks(self, inst, family, addr_data):
        for adv in addr_data.get("advertise_networks", []):
            network = adv["network"]
            if not isinstance(network, list):
                network = [network]
            count = adv.get("no_of_network", 1)
            for ip in generate_ips(network, count):
                prefix = str(ipaddress.ip_network(frr_unicode(ip)))
                if adv.get("delete", False):
                    inst.af_remove(family, "network", prefix)
                else:
                    _add(inst.af_tree(family), "network", {"prefix": prefix})

    def imports(self, inst, family, addr_data):
        imp = addr_data.get("import") or {}
        if not imp:
            return
        name = imp["vrf"]
        words = name.split()
        if len(words) == 2 and words[0] == "route-map":
            # `import vrf route-map NAME`: the policy of every import
            leaf = "vpn-leaking/import-policy"
            inst.af_remove_leaf(family, leaf)
            if not imp.get("delete", False):
                _put(inst.af_tree(family), leaf, [words[1]])
            return
        if imp.get("delete", False):
            inst.removes.append(
                (
                    ("address-family", None),
                    (family, None),
                    ("vpn-leaking", None),
                    ("import-from-instance", name),
                )
            )
            lst = (
                inst.af_tree(family)
                .get("vpn-leaking", {})
                .get("import-from-instance", [])
            )
            lst[:] = [e for e in lst if e["instance"] != name]
            return
        tree = inst.af_tree(family).setdefault("vpn-leaking", {})
        _add(tree, "import-from-instance", {"instance": name})

    def maximum_paths(self, inst, family, addr_data):
        mp = addr_data.get("maximum_paths") or {}
        for key, leaf in (("ibgp", "ibgp"), ("ebgp", "ebgp")):
            if not mp.get(key):
                continue
            if mp.get("delete", False):
                inst.af_remove_leaf(family, "maximum-paths/" + leaf)
            else:
                _put(inst.af_tree(family), "maximum-paths/" + leaf, int(mp[key]))

    def aggregates(self, inst, family, addr_data):
        for agg in addr_data.get("aggregate_address", []):
            network = agg.get("network")
            if not network:
                continue
            prefix = str(ipaddress.ip_network(network, strict=False))
            if agg.get("delete", False):
                inst.af_remove(family, "aggregate", prefix)
                continue
            entry = {"prefix": prefix}
            if agg.get("summary", False):
                entry["summary-only"] = True
            if agg.get("as_set", False):
                entry["as-set"] = True
            _add(inst.af_tree(family), "aggregate", entry)

    def redistribute(self, inst, family, addr_data):
        for red in addr_data.get("redistribute") or []:
            if "redist_type" not in red:
                continue
            proto = red["redist_type"]
            v6 = family == "ipv6-unicast"
            if (
                proto not in REDIST
                or (v6 and proto in REDIST_V4_ONLY)
                or (not v6 and proto in REDIST_V6_ONLY)
            ):
                raise NotBuilt("redist_type", OPTION_REASON % ("redist_type", proto))
            entry = {"protocol": REDIST[proto]}
            attr = red.get("attribute")
            if attr:
                words = []
                if isinstance(attr, dict):
                    for key, value in attr.items():
                        words += [str(key), str(value)]
                else:
                    words = str(attr).split()
                pairs = dict(zip(words[::2], words[1::2]))
                if len(words) % 2 or len(pairs) != len(words) // 2:
                    raise NotBuilt("attribute", OPTION_REASON % ("attribute", attr))
                for key, value in pairs.items():
                    if key == "metric":
                        entry["metric"] = int(value)
                    elif key == "route-map":
                        entry["policy"] = [value]
                    else:
                        raise NotBuilt("attribute", OPTION_REASON % ("attribute", attr))
            if red.get("delete", False):
                inst.af_remove(family, "redistribute", entry["protocol"])
            else:
                if "policy" in entry:
                    inst.removes.append(
                        (
                            ("address-family", None),
                            (family, None),
                            ("redistribute", entry["protocol"]),
                            ("policy", None),
                        )
                    )
                _add(inst.af_tree(family), "redistribute", entry)

    def distance(self, inst, family, addr_data):
        dist = addr_data.get("distance") or {}
        if not dist:
            return
        if dist.get("delete", False):
            inst.af_remove_leaf(family, "distance")
            return
        tree = inst.af_tree(family)
        _put(tree, "distance/external", int(dist["ebgp"]))
        _put(tree, "distance/internal", int(dist["ibgp"]))
        _put(tree, "distance/local", int(dist["local"]))

    # -------------------------------------------------------- neighbors

    def _remote_as_of(self, name, dest_link, remote_as):
        nh = self.topo[name]
        if remote_as:
            return remote_as
        if "vrfs" in self.topo[self.router] or isinstance(nh["bgp"], list):
            for vrf_data in nh["bgp"]:
                if "vrf" in nh["links"][dest_link] and "vrf" in vrf_data:
                    if nh["links"][dest_link]["vrf"] == vrf_data["vrf"]:
                        return vrf_data["local_as"]
                elif "vrf" not in vrf_data:
                    return vrf_data["local_as"]
            return 0
        return nh["bgp"]["local_as"]

    def _link_local(self, name, dest_link):
        intf = self.topo[name]["links"][dest_link]["interface"]
        return get_frr_ipv6_linklocal(self.tgen, name, intf)

    def neighbors(self, inst, data, addr_type):
        """The session settings (classic __create_bgp_neighbor)."""
        neigh_data = data["address_family"][addr_type]["unicast"]["neighbor"]
        global_connect = data.get("connecttimer", 5)
        for name, peer_dict in neigh_data.items():
            remote_as = 0
            for dest_link, peer in peer_dict["dest_link"].items():
                local_asn = peer.get("local_asn") or {}
                local_as = 0
                if local_asn:
                    local_as = local_asn.get("local_as", 0)
                    remote_as = local_asn.get("remote_as", 0)
                    assert local_as != remote_as, (
                        " Configuration Error : Router must not have "
                        "same AS-NUMBER as Local AS NUMBER"
                    )
                nh = self.topo[name]
                remote_as = self._remote_as_of(name, dest_link, remote_as)
                ntype = peer.get("neighbor_type")
                if ntype == "unnumbered":
                    key = nh["links"][dest_link]["peer-interface"]
                elif ntype == "link-local":
                    key = self._link_local(name, dest_link)
                elif dest_link in nh["links"]:
                    if addr_type in nh["links"][dest_link]:
                        key = nh["links"][dest_link][addr_type].split("/")[0]
                    else:
                        key = self._link_local(name, dest_link)
                if peer.get("delete"):
                    inst.remove_peer(key)
                    inst.deleted.add(_peer_key(key))
                    return
                update_source = None
                if "peer-group" in peer:
                    p = inst.make(key, _kind(key), peer["peer-group"])
                if "source_link" in peer:
                    links = self.topo[self.router]["links"]
                    if peer["source_link"] == "lo":
                        update_source = links["lo"][addr_type].split("/")[0]
                    else:
                        update_source = links[peer["source_link"]]["interface"]
                if "peer-group" not in peer:
                    if ntype == "unnumbered":
                        p = inst.make(key, "interface-neighbor")
                    else:
                        p = inst.make(key)
                    if not remote_as:
                        raise NotBuilt("remote-as", NO_AS_REASON)
                    p.leaves["remote-as"] = _remote_as(remote_as)
                    if local_asn and local_as:
                        _put(p.leaves, "local-as/as-number", _asn(local_as))
                        if local_asn.get("replace_as") and not local_asn.get(
                            "no_prepend"
                        ):
                            raise NotBuilt("replace_as", REPLACE_AS_REASON)
                        # The entry states the whole local-as setting, as
                        # the classic command did: an option it leaves out
                        # is off, also when an earlier entry turned it on.
                        _put(
                            p.leaves,
                            "local-as/prepend-on-receive",
                            not local_asn.get("no_prepend"),
                        )
                        _put(
                            p.leaves,
                            "local-as/prepend-instance-as-on-send",
                            not local_asn.get("replace_as"),
                        )
                        _put(p.leaves, "local-as/dual-as", False)
                if addr_type == "ipv6":
                    inst.family = "ipv6-unicast"
                    inst.activate(p, "ipv6-unicast", True)
                if ntype == "link-local":
                    iface = nh["links"][dest_link]["peer-interface"]
                    _update_source(p.leaves, iface)
                    _put(p.leaves, "transport/bind-interface", iface)
                if peer.get("disable_connected_check"):
                    raise NotBuilt("disable_connected_check", CONNECTED_REASON)
                self.session(p, peer, global_connect, update_source)

    @property
    def inst(self):
        return self.instances[-1]

    def session(self, p, peer, global_connect, update_source):
        connect = peer.get("connecttimer", global_connect)
        keep_alive = peer.get("keepalivetimer", 3)
        hold_down = peer.get("holddowntimer", 10)
        if peer.get("capability"):
            _capability(p, peer["capability"])
        if update_source:
            _update_source(p.leaves, update_source)
        if int(keep_alive) != 60 and int(hold_down) != 180:
            _put(p.leaves, "timers/keepalive", int(keep_alive))
            _put(p.leaves, "timers/holdtime", int(hold_down))
        if int(connect) != 120:
            _put(p.leaves, "timers/connect-retry", int(connect))
        for key, mode in (
            ("graceful-restart", "restarter"),
            ("graceful-restart-helper", "helper"),
            ("graceful-restart-disable", "disable"),
        ):
            value = peer.get(key)
            if value:
                _put(p.leaves, "graceful-restart/mode", mode)
            elif value is False:
                self.inst.peer_remove(p, "graceful-restart/mode")
        if peer.get("password"):
            p.leaves["tcp-md5-password"] = str(peer["password"])
        if peer.get("no_password"):
            self.inst.peer_remove(p, "tcp-md5-password")
        hops = peer.get("ebgp_multihop", 1)
        if hops > 1:
            p.leaves["ebgp-multihop"] = int(hops)
            p.leaves["connected-check"] = False

    def default_originate(self, inst, addr_data, addr_type):
        family = _family(addr_type)
        for name, peer_dict in addr_data["default_originate"].items():
            links = self.topo[name]["links"]
            if "dest-link" in peer_dict:
                link = peer_dict["dest-link"]
            elif "add_type" in peer_dict:
                link = peer_dict["add_type"]
            else:
                link = self.router
            key = links[link][addr_type].split("/")[0]
            inst.family = family
            p = inst.peer(key)
            if peer_dict.get("delete"):
                # classic: the no form drops the route-map with the setting
                inst.peer_remove(p, "default-originate", family)
            else:
                leaf = "default-originate/policy"
                if "route_map" in peer_dict:
                    inst.peer_remove(p, leaf, family)
                tree = p.af.setdefault(family, {})
                _put(tree, "default-originate/enabled", True)
                if "route_map" in peer_dict:
                    _put(tree, leaf, [peer_dict["route_map"]])

    def neighbor_families(self, inst, data, addr_type):
        """The family settings (classic __create_bgp_unicast_address_family)."""
        afs = data["address_family"]
        neigh_data = afs[addr_type]["unicast"]["neighbor"]
        ip_addr = None
        for peer_name, peer_dict in neigh_data.items():
            for dest_link, peer in peer_dict["dest_link"].items():
                deactivate = None
                nh = self.topo[peer_name]
                if "source_link" in peer and peer["source_link"] == "lo":
                    for link, ldata in sorted(nh["links"].items()):
                        if ldata.get("type") == "loopback" and dest_link == link:
                            ip_addr = ldata[addr_type].split("/")[0].lower()
                else:
                    ntype = peer.get("neighbor_type")
                    if ntype == "unnumbered":
                        ip_addr = nh["links"][dest_link]["peer-interface"]
                    elif ntype == "link-local":
                        ip_addr = self._link_local(peer_name, dest_link)
                    elif dest_link in nh["links"]:
                        if addr_type in nh["links"][dest_link]:
                            ip_addr = nh["links"][dest_link][addr_type].split("/")[0]
                        else:
                            ip_addr = self._link_local(peer_name, dest_link)
                        if (
                            addr_type == "ipv4"
                            and afs.get("ipv6")
                            and check_address_types("ipv6")
                            and "ipv6" in nh["links"][dest_link]
                        ):
                            deactivate = nh["links"][dest_link]["ipv6"].split("/")[0]
                inst.family = _family(addr_type)
                if _peer_key(ip_addr) in inst.deleted:
                    # classic refuses the lines of a neighbor it removed,
                    # the deactivation of the other address still takes
                    if deactivate and peer.get("activate") is None:
                        inst.activate(inst.peer(deactivate), inst.cur(), False)
                    continue
                p = inst.peer(ip_addr)
                activate = peer.get("activate")
                if activate is not None:
                    inst.family = _family(activate)
                    inst.activate(p, inst.family, True)
                if deactivate and activate is None:
                    inst.activate(inst.peer(deactivate), inst.cur(), False)
                if peer.get("deactivate") is not None:
                    inst.family = _family(peer["deactivate"])
                    inst.activate(p, inst.family, False)
                self.peer_family(inst, p, peer, addr_type)

    def peer_family(self, inst, p, peer, addr_type):
        tree = p.af.setdefault(inst.cur(), {})
        nhs = peer.get("next_hop_self")
        if nhs is True:
            _put(tree, "next-hop-self/enabled", True)
        elif nhs is not None:
            inst.peer_remove(p, "next-hop-self/enabled", inst.cur())
            tree = p.af.setdefault(inst.cur(), {})
        if peer.get("send_community"):
            _put(tree, "send-community/standard", True)
        if peer.get("no_send_community"):
            kind = peer["no_send_community"]
            if kind not in COMMUNITY_KINDS:
                raise NotBuilt("no_send_community", OPTION_REASON % ("kind", kind))
            for k in COMMUNITY_KINDS[kind]:
                _put(tree, "send-community/" + k, False)
        if peer.get("capability") and addr_type == "ipv6":
            inst.family = "ipv4-unicast"
            inst.activate(p, "ipv4-unicast", True)
            tree = p.af.setdefault(inst.cur(), {})
        if "allowas_in" in peer:
            _put(tree, "allow-own-as", _allow(peer["allowas_in"]))
        if "no_allowas_in" in peer:
            inst.peer_remove(p, "allow-own-as", inst.cur())
            tree = p.af.setdefault(inst.cur(), {})
        if "shutdown" in peer:
            p.leaves["admin-state"] = "disable" if peer["shutdown"] else "enable"
        for kind in ("prefix_lists", "route_maps"):
            for binding in peer.get(kind) or []:
                if not binding.get("name"):
                    continue
                direction = binding.get("direction", "in")
                if direction not in ("in", "out"):
                    raise NotBuilt(kind, OPTION_REASON % ("direction", direction))
                leaf = "%s-%s" % (
                    "import" if direction == "in" else "export",
                    "prefix-list" if kind == "prefix_lists" else "policy",
                )
                if binding.get("delete", False):
                    inst.peer_remove(p, leaf, inst.cur())
                    tree = p.af.setdefault(inst.cur(), {})
                elif kind == "prefix_lists":
                    tree[leaf] = binding["name"]
                else:
                    tree = inst.peer_bind(p, leaf, binding["name"])
        allowas = peer.get("allowas-in")
        if allowas:
            # a line without a route-map takes the route-map away, the no
            # form takes both (bgp_neighbor_af_allowas_in_set(), _unset())
            if allowas.get("delete", False):
                inst.peer_remove(p, "allow-own-as", inst.cur())
                inst.peer_remove(p, "allow-own-as-policy", inst.cur())
                tree = p.af.setdefault(inst.cur(), {})
            else:
                if allowas.get("origin", False):
                    tree["allow-own-as"] = "origin"
                else:
                    tree["allow-own-as"] = _allow(allowas.get("number_occurences"))
                if allowas.get("route_map"):
                    tree = inst.peer_bind(
                        p, "allow-own-as-policy", allowas["route_map"]
                    )
                else:
                    inst.peer_remove(p, "allow-own-as-policy", inst.cur())
                    tree = p.af.setdefault(inst.cur(), {})
        if not tree:
            p.af.pop(inst.cur(), None)


def _allow(value):
    if value in (None, "", {}):
        return 3
    if str(value) == "origin":
        return "origin"
    return int(value)


def _add(tree, lst, entry):
    """An entry of a keyed list: a later one of the same key replaces it."""
    entries = tree.setdefault(lst, [])
    for i, old in enumerate(entries):
        if _entry_key(lst, old) == _entry_key(lst, entry):
            entries[i] = entry
            return
    entries.append(entry)


def _update_source(leaves, src):
    try:
        ipaddress.ip_address(src)
    except ValueError:
        _put(leaves, "transport/source-interface", src)
        return
    _put(leaves, "transport/source-address", src)


def _capability(peer, word):
    if word not in CAPABILITY:
        raise NotBuilt("capability", OPTION_REASON % ("capability", word))
    _put(peer.leaves, CAPABILITY[word], True)


# ------------------------------------------------------------- the edits


def _vrf_path(name):
    return ((VRF_LIST, name),)


def _instance_path(inst):
    name = tool_model.DEFAULT_VRF if inst.kind == "base" else inst.name
    return _vrf_path(name) + (("frr-bgp:bgp", None),)


def _evpn_path(name, domain):
    "The path of the tenant EVPN of vrf entry name in domain."
    return _vrf_path(name) + ((TENANT, None), ("domain", domain), ("evpn", None))


def _declared_domain(doc):
    """Declare the EVPN domain in doc, its underlay the vrf entry default
    (made where missing)."""
    _vrf(doc, tool_model.DEFAULT_VRF)
    doc.setdefault(SERVICES, {})["domain"] = [
        {
            "name": EVPN_DOMAIN,
            "transport": {"vxlan": {}},
            "underlay-vrf": tool_model.DEFAULT_VRF,
        }
    ]


def edits(topo, input_dict, router, tgen=None, build=False, state=None):
    """The edits of router's BGP input: (merge, removes). merge is the
    document of what the input sets ({} for nothing), removes the nodes it
    takes away, each a path of (name, key value or None) pairs from the
    top. topo is the routers of the JSON topology, input_dict the
    router's entry ("bgp": a dict or a list of them). build: the input
    is a start or a build over the running configuration, an instance
    without local_as is skipped as the classic helper skips it.

    state is the router's model data the edits apply to: by default with
    tgen the start kept for a build, else mgmtd's running datastore. The
    edits write the RD of each import source that has none
    (source_rds()) and the type of each vrf entry they change (types())."""
    reader = _Reader(topo, router, tgen, build)
    data = input_dict.get("bgp")
    if data is None:
        return {}, []
    for bgp_data in data if isinstance(data, list) else [data]:
        reader.bgp(copy.deepcopy(bgp_data))
    doc = {}
    removes = []
    if state is None and tgen is not None:
        state = router_state(tgen, router, build)
    domain = _domain(state or {})
    declare = reader.domain
    for inst in reader.instances:
        top = _instance_path(inst)
        evpn = _evpn_path(top[0][1], domain or EVPN_DOMAIN)
        if inst.removed:
            removes.append(top)
            if inst.kind != "base":
                # the tenant's EVPN settings of the classic instance
                removes += [evpn + ((name, None),) for name in TENANT_EVPN_KEYS]
            continue
        removes += [top + r for r in inst.removes]
        tool_model.place_instance(doc, inst.kind, inst.name, inst.tree())
        removes += [evpn + r for r in inst.evpn_removes]
        if inst.evpn:
            _vrf(doc, top[0][1])[TENANT] = {
                "domain": [{"name": evpn[2][1], "evpn": copy.deepcopy(inst.evpn)}]
            }
            # a tenant names the domain
            declare = True
    if declare and domain is None:
        _declared_domain(doc)
    source_rds(doc, removes, state or {})
    leak_base(doc, removes, state or {})
    types(doc, removes, state or {})
    return doc, removes


def vni_edits(vrfs, state):
    """The edits of the VNIs of vrfs (the entries of create_vrf_cfg():
    name, vni, no_vni): zebra's `vrf NAME / vni N` is in the model the
    L3VNI of the tenant NAME in the EVPN domain. state is the router's
    model data, the domain is declared where it has none."""
    domain = _domain(state)
    name = domain or EVPN_DOMAIN
    doc, removes = {}, []
    for vrf in vrfs:
        if vrf.get("no_vni"):
            removes.append(_evpn_path(vrf["name"], name) + (("l3vni", None),))
        if vrf.get("vni"):
            _vrf(doc, vrf["name"])[TENANT] = {
                "domain": [{"name": name, "evpn": {"l3vni": int(vrf["vni"])}}]
            }
    if doc and domain is None:
        _declared_domain(doc)
    types(doc, removes, state)
    return doc, removes


def types(doc, removes, state):
    """Add to the edits (doc, removes) on state the type of each vrf entry
    whose content asks for more than it has (vrf_types.typed())."""
    after = copy.deepcopy(state)
    for path in removes:
        _removed(after, path)
    merge(after, doc)
    for entry in vrf_types.typed(after).get(VRF_LIST, []):
        if "type" not in entry:
            continue
        old = [e for e in after.get(VRF_LIST, []) if e["name"] == entry["name"]]
        if old and old[0].get("type") == entry["type"]:
            continue
        _vrf(doc, entry["name"])["type"] = entry["type"]


def _domain(state):
    """The name of the EVPN domain of state (model data), or None."""
    domains = state.get(SERVICES, {}).get("domain", [])
    return domains[0]["name"] if domains else None


def _vrf(doc, name):
    """The vrf entry name of doc, made where missing."""
    entries = doc.setdefault(VRF_LIST, [])
    for entry in entries:
        if entry["name"] == name:
            return entry
    entry = {"name": name}
    entries.append(entry)
    return entry


def router_state(tgen, router, build):
    """The model data edits of router apply to: the start kept for a
    build, else mgmtd's running datastore."""
    if build:
        return _read(_path(tgen, router, BUILD_FILE)) or {}
    from lib.mgmt_edit import datastore

    node = tgen.gears[router]
    state = datastore(node, "running", "/" + VRF_LIST)
    state.update(datastore(node, "running", "/" + SERVICES))
    return state


_RD = "export-route-distinguisher"


def _rd_path(name, family):
    return _vrf_path(name) + (
        ("frr-bgp:bgp", None),
        ("address-family", None),
        (family, None),
        ("vpn-leaking", None),
        (_RD, None),
    )


def _rd_nodes(doc):
    """{(vrf entry name, family): (RD, its vpn-leaking)} of doc."""
    out = {}
    for entry in doc.get(VRF_LIST, []):
        afs = entry.get("frr-bgp:bgp", {}).get("address-family", {})
        for family, tree in afs.items():
            vpn = tree.get("vpn-leaking", {})
            if _RD in vpn:
                out[(entry["name"], family)] = (vpn[_RD], vpn)
    return out


def _removed(doc, path):
    """Take the node at path (a removal's path) out of doc."""
    node = doc
    for i, (name, key) in enumerate(path):
        if not isinstance(node, dict) or name not in node:
            return
        last = i == len(path) - 1
        if key is None:
            if last:
                del node[name]
                return
            node = node[name]
            continue
        entries = [e for e in node[name] if _entry_key(name, e) == key]
        if not entries:
            return
        if last:
            node[name].remove(entries[0])
            return
        node = entries[0]


def source_rds(doc, removes, state):
    """Add to the edits (doc, removes) on state the RD of each family that
    another instance imports and that has none, as the converter writes it
    (source_rds() of tools/bgp-convert/model.py, whose pins are the RDs
    state has on families that leak nothing with the VPN table: the input
    writes no RD, such an RD was written here). An RD written stays while
    its instance does, and goes from a family that comes to import."""
    after = copy.deepcopy(state)
    for path in removes:
        _removed(after, path)
    merge(after, doc)
    now = {k: rd for k, (rd, _) in _rd_nodes(after).items()}
    pins = {}
    for key, (rd, vpn) in _rd_nodes(after).items():
        rest = {k: v for k, v in vpn.items() if k != "import-from-instance"}
        if tool_model.leaks_nothing(rest):
            pins[key] = rd
            del vpn[_RD]
    tool_model.source_rds(after, pins)
    want = {k: rd for k, (rd, _) in _rd_nodes(after).items()}
    for (name, family), rd in sorted(want.items()):
        if now.get((name, family)) != rd:
            tree = {"address-family": {family: {"vpn-leaking": {_RD: rd}}}}
            entry = {"name": name, "frr-bgp:bgp": tree}
            merge(doc, {VRF_LIST: [entry]})
    for name, family in sorted(set(now) - set(want)):
        removes.append(_rd_path(name, family))


def leak_base(doc, removes, state):
    """Add to the edits (doc, removes) on state the base instance when an
    instance of a VRF leaks and vrf default has no BGP: leaking goes
    through the base instance's VPN table, which classic makes by itself
    (hidden, with the AS of the leaking instance) and the model needs
    written."""
    after = copy.deepcopy(state)
    for path in removes:
        _removed(after, path)
    merge(after, doc)
    asn = None
    for entry in after.get(VRF_LIST, []):
        bgp = entry.get("frr-bgp:bgp")
        if not bgp:
            continue
        if entry["name"] == tool_model.DEFAULT_VRF:
            return
        afs = bgp.get("address-family", {})
        if asn is None and any(t.get("vpn-leaking") for t in afs.values()):
            asn = bgp.get("autonomous-system")
    if asn is not None:
        tool_model.place_instance(doc, "base", None, {"autonomous-system": asn})


def xpath(path):
    """The XPath of a removal's path."""
    parts = []
    for name, key in path:
        part = name
        if key is not None:
            names = LIST_KEYS[name]
            if not isinstance(names, tuple):
                names, key = (names,), (key,)
            for leaf, value in zip(names, key):
                quote = "'" if "'" not in str(value) else '"'
                part += "[%s=%s%s%s]" % (leaf, quote, value, quote)
        parts.append(part)
    return "/" + "/".join(parts)


# The longest JSON of one edit: vtysh refuses a line of VTY_BUFSIZ (8192)
# bytes or more, and the line also holds the edit's op and xpath.
EDIT_LIMIT = 6000


def _size(data):
    return len(json.dumps(data, separators=(",", ":")))


def _cut(name, value, limit=EDIT_LIMIT):
    """{name: value} cut into documents of at most limit that merge into
    it: a container by its children, a list by its entries, an entry too
    large by its children, each with the entry's key."""
    if _size({name: value}) <= limit:
        return [{name: value}]
    if isinstance(value, dict) and value:
        inner = limit - _size({name: {}})
        return [{name: p} for k in value for p in _cut(k, value[k], inner)]
    if isinstance(value, list):
        key = LIST_KEYS.get(name, LIST_KEYS.get(name.split(":")[-1]))
        if key is not None and not isinstance(key, tuple):
            key = (key,)
        out, group = [], []
        for entry in value:
            if _size({name: group + [entry]}) <= limit:
                group.append(entry)
                continue
            if group:
                out.append({name: group})
            group = []
            if _size({name: [entry]}) <= limit or key is None:
                group = [entry]
                continue
            head = {k: entry[k] for k in key}
            inner = limit - _size({name: [dict(head, x={})]})
            for child in entry:
                if child in key:
                    continue
                for part in _cut(child, entry[child], inner):
                    out.append({name: [dict(head, **part)]})
        if group:
            out.append({name: group})
        return out
    return [{name: value}]


def edit_list(doc, removes):
    """The (op, xpath, data) edits of one commit: the removals first, then
    the merges of each module, cut to fit a vtysh line (EDIT_LIMIT). A
    merge names a list entry: each entry of the vrf list is merged at its
    own path."""
    out = [("remove", xpath(path), None) for path in removes]
    for module, data in doc.items():
        for part in _cut(module, data):
            if module != VRF_LIST:
                out.append(("merge", "/" + module, part))
                continue
            for entry in part[VRF_LIST]:
                out.append(
                    ("merge", xpath(_vrf_path(entry["name"])), {VRF_LIST: [entry]})
                )
    return out


def merge(into, doc):
    """Merge doc into into, as mgmtd merges: list entries by their key."""
    for name, value in doc.items():
        old = into.get(name)
        if isinstance(value, dict) and isinstance(old, dict):
            merge(old, value)
        elif (
            isinstance(value, list)
            and isinstance(old, list)
            and value
            and isinstance(value[0], dict)
        ):
            keyed = name in LIST_KEYS
            for entry in value:
                for o in old:
                    if keyed and _entry_key(name, o) == _entry_key(name, entry):
                        merge(o, entry)
                        break
                else:
                    old.append(copy.deepcopy(entry))
        else:
            into[name] = copy.deepcopy(value)
    return into


# ----------------------------------------------------------- the routers


def commit(tgen, router, doc, removes):
    """Commit one router's edits in one commit: True, or the refusal as
    text, as the classic helper answers a line the daemon refuses with
    False. A mgmtd that does not answer fails the test."""
    from lib.mgmt_edit import _session, rejections, vtysh_lines

    if not doc and not removes:
        return True
    status, out = vtysh_lines(tgen.gears[router], _session(edit_list(doc, removes)))
    bad = rejections(out)
    if status == 0 and not bad and "error" not in out.lower():
        return True
    return "%s: commit refused, vtysh exit %s, rejected %s\n%s" % (
        router,
        status,
        bad,
        out,
    )


def load(tgen, router, doc, removes):
    """Commit one router's edits in one commit: it must succeed."""
    result = commit(tgen, router, doc, removes)
    assert result is True, result
    return True


def _path(tgen, router, name):
    return os.path.join(tgen.logdir, router, name)


def _read(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def keep_start(tgen, router, doc, removes=()):
    """Add the edits (doc, removes) to the build of router that
    load_builds() commits. A removal takes its node out of what the build
    set so far and goes to the build's removals, which the commit applies
    before the build's merge."""
    path = _path(tgen, router, BUILD_FILE)
    rpath = _path(tgen, router, BUILD_REMOVES_FILE)
    built = _read(path) or {}
    built_removes = _read(rpath) or []
    for node in removes:
        _removed(built, node)
        built_removes.append(node)
    merge(built, doc)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(built, f, indent=2)
    if built_removes:
        with open(rpath, "w", encoding="utf-8") as f:
            json.dump(built_removes, f, indent=2)


def load_builds(tgen, routers):
    """Commit the build of each router that has one, one commit each. A
    build is committed whole once: the next build starts empty."""
    for router in routers:
        path = _path(tgen, router, BUILD_FILE)
        rpath = _path(tgen, router, BUILD_REMOVES_FILE)
        built = _read(path)
        if built is None:
            continue
        removes = [tuple(tuple(step) for step in node) for node in _read(rpath) or []]
        if built or removes:
            load(tgen, router, built, removes)
        os.unlink(path)
        if os.path.exists(rpath):
            os.unlink(rpath)
    return True


def _instances(data):
    """The AS of each BGP instance of model data, by the path of the
    instance."""
    out = {}
    for entry in data.get(VRF_LIST, []):
        if "frr-bgp:bgp" in entry:
            path = _vrf_path(entry["name"]) + (("frr-bgp:bgp", None),)
            out[path] = entry["frr-bgp:bgp"].get("autonomous-system")
    for entry in data.get("frr-bgp:bgp", {}).get("view", []):
        path = (("frr-bgp:bgp", None), ("view", entry["name"]))
        out[path] = entry.get("autonomous-system")
    return out


def changed_as(start, running):
    """The removals of the instances of running model data whose AS
    differs from the AS of the same instance in start."""
    want = _instances(start)
    removes = [
        path
        for path, asn in _instances(running).items()
        if path in want and want[path] != asn
    ]
    base = _vrf_path(tool_model.DEFAULT_VRF) + (("frr-bgp:bgp", None),)
    if base in removes:
        # an L3VNI takes its AS from vrf default: the tenants' L3VNIs and
        # what needs them go with it, the start brings them back
        for entry in running.get(VRF_LIST, []):
            for domain in entry.get(TENANT, {}).get("domain", []):
                if "l3vni" not in domain.get("evpn", {}):
                    continue
                evpn = _evpn_path(entry["name"], domain["name"])
                removes += [
                    evpn + ((key, None),) for key in ("l3vni",) + TENANT_EVPN_KEYS
                ]
    return removes


def remove_changed_as(tgen, router, start, running):
    """Remove each instance of router that runs with another AS than its
    start gives it: bgpd takes no new AS for a running instance."""
    removes = changed_as(start, running)
    if removes:
        load(tgen, router, {}, removes)
    return True
