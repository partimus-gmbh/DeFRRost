# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The functions of lib/policy_model.py with the data of /policy (frr-policy).

A test goes on to write a policy with the same words: route_map() with
entry(), match() and action(), prefix_list(), community_list() and their
siblings. Where such data is put together for an edit (route_maps(),
filters(), bgp_lists(), of_kind(), alone()) it becomes policy statements and
sets here, by the converter of stored files (tools/bgp-convert/topolicy.py).
So a test and a stored file that say the same have the same policy.

What a condition on a list becomes depends on the list: an expanded one is a
list of patterns, a standard one with more than one value is asked for all of
them. route_maps(..., lists=words_of_lists(...)) names the lists of the maps
in the words of the builders, and writes them too. A list that is not given
counts as a standard one with one value, and only the maps come out.

What has no form in /policy raises Refused with the converter's reason: a
prefix list that denies before it permits, call and goto. The members of a set
have no sequence number: at_prefix() names one of a prefix list by its prefix.
The IPv4 and the IPv6 access lists stay in frr-filter, at ACCESS_LISTS.

Read back (entries(), entry_at(), match_values() and their siblings) a policy
is what /policy says: an entry of a map is found by its sequence number, which
is its name, and match_values() gives what stands at the condition.
"""

import json
import os
import sys
from copy import deepcopy

from lib import policy_model as words
from lib.bgp_model_config import _TOOL, _load_tool
from lib.mgmt_edit import native_edit_result

# the words that a policy is written in
from lib.policy_model import (  # noqa: F401
    Refused,
    access_list,
    action,
    as_path_list,
    change,
    community_list,
    condition,
    entry,
    filter_list,
    match,
    match_list,
    prefix,
    prefix_list,
    route_map,
    running,
)

POLICY = "frr-policy:policy"
ACCESS = "frr-filter:lib"

# The roots by their names, and the paths. Prefix lists and MAC lists are at
# FILTERS, IPv4 and IPv6 access lists at ACCESS_LISTS.
ROUTE_MAP = FILTER = BGP_POLICY = POLICY
ROUTE_MAPS = FILTERS = BGP_LISTS = "/" + POLICY
ACCESS_LISTS = "/" + ACCESS

# The modules of the converter, which name each other without a package.
_MODULES = (
    "classic",
    "conffile",
    "model",
    "policy",
    "policyfamilies",
    "policyforms",
    "policyplaces",
    "yangtree",
)


def _load_converter():
    saved = {name: sys.modules.pop(name, None) for name in _MODULES}
    try:
        path = os.path.join(os.path.dirname(_TOOL), "topolicy.py")
        return _load_tool("bgp_convert_topolicy", path)
    finally:
        for name, module in saved.items():
            sys.modules.pop(name, None)
            if module is not None:
                sys.modules[name] = module


_tool = _load_converter()

# ------------------------------------------------------------- conversion

_COMMUNITY_KINDS = {
    "match-community": "community-list",
    "match-extcommunity": "extended-community-list",
    "match-large-community": "large-community-list",
    "comm-list-add": "community-list",
    "comm-list-delete": "community-list",
    "comm-list-replace": "community-list",
    "extended-comm-list-delete": "extended-community-list",
    "large-comm-list-delete": "large-community-list",
}
_ONE_VALUE = {
    "community-list": {"community": [{"global-admin": 1, "local-admin": 1}]},
    "extended-community-list": {
        "route-target": {"as2": [{"global-admin": 1, "local-admin": 1}]}
    },
    "large-community-list": {
        "large-community": [{"global-admin": 1, "local-data-1": 1, "local-data-2": 1}]
    },
}


def _short(clause):
    return words.identity(clause.get("condition") or clause.get("action")).split(":")[1]


def _named_lists(clause):
    "The lists that a clause names, each (kind, family or None, name)."
    name = _short(clause)
    value = {k.split(":")[-1]: v for k, v in words.value_of(clause).items()}
    if name in _COMMUNITY_KINDS:
        inner = value.get("comm-list")
        if isinstance(inner, dict):
            listed = inner.get("comm-list-name")
        else:
            listed = next((v for k, v in value.items() if "name" in k), None)
        return [(_COMMUNITY_KINDS[name], None, listed)] if listed else []
    if "list-name" not in value:
        return []
    listed = value["list-name"]
    if name == "as-path-list":
        return [("as-path-list", None, listed)]
    if name == "mac-address-list":
        return [("access-list", "mac", listed)]
    family = "ipv6" if name.startswith("ipv6") else "ipv4"
    kind = "access-list" if name.endswith("address-list") else "prefix-list"
    return [(kind, family, listed)]


def _stand_in(kind, family, name):
    "A list of one permitted value, for a clause that names one nobody gave."
    held = {"sequence": 5, "action": "permit"}
    if kind in _ONE_VALUE:
        held.update(deepcopy(_ONE_VALUE[kind]))
        return {"name": name, "type": "standard", "entry": [held]}
    if kind == "as-path-list":
        return {"name": name, "entry": [dict(held, regex=".*")]}
    if family == "mac":
        held["mac"] = "00:00:5e:00:53:01"
    else:
        held["any"] = [None]
    return {"type": family, "name": name, "entry": [held]}


def _clauses(maps):
    for one in maps:
        for held in one.get("entry", []):
            yield from held.get("match-condition", []) + held.get("set-action", [])


def _whole(one):
    """The map with a verdict in every entry, and the names of the entries that
    did not say one."""
    one = deepcopy(one)
    silent = set()
    for held in one.get("entry", []):
        if "action" not in held:
            held["action"] = "permit"
            silent.add(str(held["sequence"]))
        for leaf, clauses in (
            ("condition", "match-condition"),
            ("action", "set-action"),
        ):
            for clause in held.get(clauses, []):
                clause[leaf] = words.identity(clause[leaf])
    return one, silent


def _drop_stand_in(tree, kind, name):
    gone = (name, name + "-acl")
    for new in {"access-list": ("mac-list", "prefix-list")}.get(kind, (kind,)):
        tree[new] = [o for o in tree.get(new, []) if o["name"] not in gone]
        if not tree[new]:
            del tree[new]


def at_neighbor(direction, family="ipv4-unicast", external=True, address="192.0.2."):
    """Where a map is bound, for route_maps(): the import or the export of a
    neighbor in a family, of another AS or not. address is what its address
    starts with, 2001:db8:: for a session over IPv6."""
    return {
        "leaf": direction + "-route-map",
        "family": family,
        "remote-as": 65001 if external else 65000,
        "address": address,
    }


def _binding(maps, bound):
    "An instance of BGP that binds every one of maps, each at a neighbor."
    neighbors = [
        {
            "address": "%s%d" % (bound["address"], at + 1),
            "remote-as": bound["remote-as"],
            "address-family": {bound["family"]: {bound["leaf"]: one["name"]}},
        }
        for at, one in enumerate(maps)
    ]
    bgp = {"autonomous-system": 65000, "neighbor": neighbors}
    return [{"name": "default", "frr-bgp:bgp": bgp}]


def convert(doc, bound=None):
    """The tree below /policy of doc, the data of frr-route-map, frr-filter and
    frr-bgp-policy by their roots. The lists that a map names and doc has not
    are not in it. bound: what at_neighbor() gives."""
    doc = {root: deepcopy(doc.get(root, {})) for root in words.SECTIONS.values()}
    silent, maps, missing = {}, [], []
    for one in doc[words.ROUTE_MAP].get("route-map", []):
        one, silent[one["name"]] = _whole(one)
        maps.append(one)
    if maps:
        doc[words.ROUTE_MAP]["route-map"] = maps
    for clause in _clauses(maps):
        for kind, family, name in _named_lists(clause):
            held = doc[words.KINDS[kind]].setdefault(kind, [])
            if any(
                o["name"] == name and (family is None or o["type"] == family)
                for o in held
            ):
                continue
            held.append(_stand_in(kind, family, name))
            missing.append((kind, name))
    if bound:
        doc["frr-vrf:vrf"] = _binding(maps, bound)
    conversion = _tool.Conversion("", doc, {})
    made = conversion.run()
    if made is None:
        raise Refused("; ".join(text for _, text in conversion.result.refusals))
    tree = made[1].get(POLICY, {})
    for kind, name in missing:
        _drop_stand_in(tree, kind, name)
    for statement in tree.get("policy-statement", []):
        unsaid = silent.get(statement["name"])
        if not unsaid:
            continue
        for held in statement.get("entry", []):
            if held["name"] in unsaid:
                del held["action"]["type"]
                if not held["action"]:
                    del held["action"]
        # a part of a map says nothing about its end
        statement.pop("default-action", None)
    return tree


def together(*data):
    "The data of several builders in one, by root and kind."
    out = {}
    for part in data:
        for root, tree in (part or {}).items():
            for kind, objects in tree.items():
                out.setdefault(root, {}).setdefault(kind, []).extend(objects)
    return out


# ------------------------------------------------- the policy a test writes


def route_maps(*maps, lists=None, bound=None):
    """The data of a merge at ROUTE_MAPS. lists: the lists that the maps name, as
    words_of_lists(), words_of_filters() or both together() give them. They are
    written too. bound: at_neighbor(...), for a map with a clause whose form
    depends on where it is bound (peer, peer-address, as-path exclude and
    replace), which is refused without it."""
    doc = together({words.ROUTE_MAP: {"route-map": maps}}, lists)
    return {POLICY: convert(doc, bound)}


def words_of_filters(prefix_lists=None, access_lists=None):
    "Prefix lists and access lists in the words of a test, for route_maps()."
    return words.filters(prefix_lists, access_lists)


def words_of_lists(**lists):
    "The lists of BGP in the words of a test, for route_maps()."
    return words.bgp_lists(**lists)


def filters(prefix_lists=None, access_lists=None):
    """The data of a merge at FILTERS, or at ACCESS_LISTS for IPv4 and IPv6
    access lists. Both at once have two roots, see at_root()."""
    stay = [o for o in access_lists or [] if o["type"] != "mac"]
    macs = [o for o in access_lists or [] if o["type"] == "mac"]
    out = {}
    if prefix_lists or macs:
        out[POLICY] = convert(words.filters(prefix_lists or [], macs))
    if stay:
        out[ACCESS] = {"access-list": stay}
    return out


def bgp_lists(**lists):
    """The data of a merge at BGP_LISTS: as_path, community, large_community,
    extended_community, community_alias, large_community_alias."""
    return {POLICY: convert(words.bgp_lists(**lists))}


def of_kind(kind, *objects):
    "The data of a merge at the root that holds objects of kind."
    if kind == "access-list":
        return filters(access_lists=list(objects))
    return {POLICY: convert(words.of_kind(kind, *objects))}


def at_root(data):
    "The path for an edit with data: its one root, or / for more than one."
    return "/" + next(iter(data)) if len(data) == 1 else "/"


def alone(kind, *objects):
    "The data of a merge or replace at the path of one list of kind itself."
    if kind == "access-list" and any(o["type"] != "mac" for o in objects):
        return words.alone(kind, *objects)
    tree = convert(words.of_kind(kind, *objects))
    if len(tree) != 1:
        raise Refused("a %s that becomes more than one list" % kind)
    return {"frr-policy:" + new: held for new, held in tree.items()}


def entry_alone(kind, data):
    "The data of a merge at the path of one entry of a map or an AS path list."
    if kind == "access-list":
        return words.entry_alone(kind, data)
    if kind not in ("route-map", "as-path-list"):
        raise Refused("a %s has no entries with a name" % kind)
    tree = convert(words.of_kind(kind, {"name": "X", "entry": [data]}))
    return {"frr-policy:entry": tree[_new_kind(kind)][0]["entry"]}


# -------------------------------------------------------------- the paths

# Where the conditions and the changes of today stand below an entry.
FROM = {
    "as-path-list": "as-path/list",
    "aspa": "aspa",
    "evpn-l2vni": "evpn/l2vni",
    "evpn-l3vni": "evpn/l3vni",
    "evpn-route-type": "evpn/route-type",
    "evpn-rt2-mpls-label1": "evpn/rt2-mpls-label1",
    "evpn-rt2-mpls-label2": "evpn/rt2-mpls-label2",
    "evpn-rt5-mpls-label": "evpn/rt5-mpls-label",
    "ipv4-address-list": "prefix-list",
    "ipv4-multicast-group-prefix-list": "multicast/group-prefix-list",
    "ipv4-next-hop-prefix-list": "next-hop/prefix-list",
    "ipv4-nexthop": "next-hop/address",
    "ipv4-prefix-list": "prefix-list",
    "ipv6-multicast-group-prefix-list": "multicast/group-prefix-list",
    "ipv6-prefix-list": "prefix-list",
    "mac-address-list": "mac-list",
    "match-as-path-count": "as-path/max-length",
    "match-community": "community",
    "match-community-limit": "community/max-count",
    "match-extcommunity": "extended-community",
    "match-extcommunity-limit": "extended-community/max-count",
    "match-large-community": "large-community",
    "match-metric": "metric",
    "match-tag": "tag",
    "match-vpn-dataplane": "vpn-dataplane",
    "multicast-source-interface": "multicast/source-interface",
    "peer": "received-from",
    "rpki": "rpki",
    "rpki-extcommunity": "rpki-extended-community",
    "source-protocol": "protocol",
}
ACTION = {
    "aigp-metric": "aigp-metric",
    "as-path-exclude": "as-path/exclude",
    "as-path-prepend": "as-path/prepend",
    "as-path-replace": "as-path/replace",
    "comm-list-add": "community/add",
    "comm-list-delete": "community/remove",
    "comm-list-replace": "community/set",
    "extended-comm-list-delete": "extended-community/remove",
    "forwarding-address": "forwarding-address",
    "ipv4-next-hop": "next-hop",
    "ipv6-next-hop": "next-hop",
    "ipv6-nexthop-global": "next-hop",
    "ipv6-peer-address": "next-hop",
    "ipv6-prefer-global": "next-hop",
    "large-comm-list-delete": "large-community/remove",
    "metric-type": "metric-type",
    "set-community": "community",
    "set-evpn-gateway-ip-ipv4": "evpn/gateway-ip",
    "set-evpn-gateway-ip-ipv6": "evpn/gateway-ip",
    "set-evpn-l2vni": "evpn/l2vni",
    "set-evpn-l3vni": "evpn/l3vni",
    "set-evpn-rt2-mpls-label1": "evpn/rt2-mpls-label1",
    "set-evpn-rt2-mpls-label2": "evpn/rt2-mpls-label2",
    "set-evpn-rt5-mpls-label": "evpn/rt5-mpls-label",
    "set-extcommunity-color": "extended-community",
    "set-extcommunity-evpn-rmac": "evpn/router-mac",
    "set-extcommunity-lb": "extended-community/link-bandwidth",
    "set-extcommunity-none": "extended-community/remove",
    "set-extcommunity-rt": "extended-community",
    "set-extcommunity-soo": "extended-community",
    "set-large-community": "large-community",
    "set-local-preference": "local-preference",
    "set-metric": "metric",
    "set-origin": "origin",
    "set-sr-te-color": "color",
    "src-address": "source-address",
    "table": "table",
    "weight": "weight",
}


def _new_kind(kind, form=None):
    "The name of a kind of today in /policy. form is that of community_list()."
    if form == "expanded":
        return kind.replace("-list", "-regex-list")
    return "policy-statement" if kind == "route-map" else kind


def _at(kind, name, sequence=None):
    path = "/%s/%s[name='%s']" % (POLICY, kind, name)
    return path if sequence is None else "%s/entry[name='%s']" % (path, sequence)


def match_name(name):
    "Where a condition stands below an entry."
    if name not in FROM:
        raise Refused("the condition %s has no place in /policy" % name)
    return "from/" + FROM[name]


def action_name(name):
    "Where a change stands below an entry."
    if name not in ACTION:
        raise Refused("the change %s has no place in /policy" % name)
    return "action/" + ACTION[name]


def at_route_map(name, sequence=None):
    return _at("policy-statement", name, sequence)


def at_match(name, sequence, condition):
    return "%s/%s" % (at_route_map(name, sequence), match_name(condition))


def at_action(name, sequence, change):
    return "%s/%s" % (at_route_map(name, sequence), action_name(change))


def at_prefix_list(family, name, sequence=None):
    "The prefix list, which can hold both families."
    if sequence is not None:
        raise Refused("an entry of a prefix list has no number: at_prefix()")
    return _at("prefix-list", name)


def at_prefix(name, network, ge=None, le=None):
    "The path of what prefix(..., network, ge, le) becomes."
    family = "ipv6" if ":" in network else "ipv4"
    held = _tool.prefix_entry(prefix(5, "permit", network, ge, le), family)
    keys = "[ip-prefix='%(ip-prefix)s'][type='%(type)s']" % held
    return "%s/prefix%s" % (_at("prefix-list", name), keys)


def at_access_list(family, name, sequence=None):
    if family != "mac":
        return words.at_access_list(family, name, sequence)
    if sequence is not None:
        raise Refused("an entry of a MAC list has no number")
    return _at("mac-list", name)


def at_filter_list(kind, family, name, sequence=None):
    at = {"prefix-list": at_prefix_list, "access-list": at_access_list}[kind]
    return at(family, name, sequence)


def at_as_path_list(name, sequence=None):
    return _at("as-path-list", name, sequence)


def at_community_list(name, sequence=None, kind="community-list", form=None):
    "form is that of community_list()."
    if sequence is not None:
        raise Refused("a value of a community list has no number")
    return _at(_new_kind(kind, form), name)


def at_alias(name, kind="community-alias"):
    "The path of an alias, which is found by its name and not by its value."
    return _at(kind, name)


def at_every(kind):
    "The path of all lists or maps of kind."
    return "/%s/%s" % (POLICY, _new_kind(kind))


def words_at_prefix_list(family, name, sequence=None):
    "A prefix list in a line of the MD-CLI, below /configure."
    if sequence is not None:
        raise Refused("an entry of a prefix list has no number: at_prefix()")
    return '%s prefix-list "%s"' % (POLICY, name)


# ---------------------------------------------- the policy a test reads back
#
# data is a whole tree, as datastore() gives it, what running() gives of the
# one root, or what datastore() gives at the path of one list.


def listed(data, kind):
    "The lists or statements of kind, a kind of today or of /policy."
    kind = _new_kind(kind)
    inside = data.get(POLICY, data)
    return inside[kind] if kind in inside else inside.get("frr-policy:" + kind, [])


def names(data, kind):
    "The names of the lists or statements of kind, sorted."
    return sorted(obj["name"] for obj in listed(data, kind))


def entries(data, kind, name):
    """The entries of a map or an AS path list, the prefixes of a prefix list.
    None when name is not there."""
    for obj in listed(data, kind):
        if obj["name"] == name:
            return obj.get("prefix" if kind == "prefix-list" else "entry", [])
    return None


def sequences(data, kind, name):
    "The numbers of the entries of a map or an AS path list, in their order."
    found = entries(data, kind, name)
    return None if found is None else [int(e["name"]) for e in found]


def entry_at(data, kind, name, sequence):
    "An entry of a map or an AS path list, None when it is not there."
    for found in entries(data, kind, name) or []:
        if found["name"] == str(sequence):
            return found
    return None


def _leaves(held, path=""):
    for key, value in held.items():
        if isinstance(value, dict):
            yield from _leaves(value, path + key + "/")
        else:
            yield path + key


def match_names(data):
    "The leaves of the conditions of an entry, by their paths below from."
    return sorted(_leaves(data.get("from", {})))


def action_names(data):
    "The leaves of the changes of an entry, by their paths below action."
    return sorted(leaf for leaf in _leaves(data.get("action", {})) if leaf != "type")


def _values(data, path):
    for part in path.split("/"):
        if not isinstance(data, dict) or part not in data:
            return []
        data = data[part]
    return [data]


def match_values(data, name):
    "What stands at condition name of an entry: a list of one, or of none."
    return _values(data, match_name(name))


def action_values(data, name):
    "What stands at change name of an entry: a list of one, or of none."
    return _values(data, action_name(name))


def drop(data, kind, *gone):
    "Take the lists or statements of kind named in gone out of data."
    kept = [obj for obj in listed(data, kind) if obj["name"] not in gone]
    data.get(POLICY, data)[_new_kind(kind)] = kept


# ------------------------------------ the helpers of lib/common_config.py


def exchanged(tree, old, new):
    """The tree below /policy without the objects of old and with those of new,
    which replace the ones of the same names."""
    out = deepcopy(tree)
    for held in (old, new):
        for kind, objects in held.items():
            gone = {o["name"] for o in objects}
            out[kind] = [o for o in out.get(kind, []) if o["name"] not in gone]
    for kind, objects in new.items():
        out[kind] = out.get(kind, []) + deepcopy(objects)
    return {kind: objects for kind, objects in out.items() if objects}


def _state(tgen, name):
    if not hasattr(tgen, name):
        setattr(tgen, name, {})
    return getattr(tgen, name)


def _load(tgen, work):
    """Send work, {router: [(section name, changes)]}, one edit per router.
    True, or the text of the first refusal. What the helpers wrote so far is
    kept for each router in the words of a test, where every entry has a
    number, and is converted as a whole."""
    written = _state(tgen, "policy_statements_written")
    for router, calls in work.items():
        node = tgen.routers()[router]
        old = written.get(router, {})
        new = deepcopy(old)
        try:
            for section_name, changes in calls:
                root = words.SECTIONS[section_name]
                new[root] = words.apply(new.get(root, {}), changes)
            before, after = convert(old), convert(new)
        except Refused as err:
            return "%s: %s" % (router, err.result)
        tree = running(node, POLICY)
        wanted = exchanged(tree, before, after)
        if json.dumps(wanted, sort_keys=True) != json.dumps(tree, sort_keys=True):
            if wanted:
                status, out = native_edit_result(
                    node, "replace", "/" + POLICY, {POLICY: wanted}
                )
            else:
                status, out = native_edit_result(node, "remove", "/" + POLICY)
            if status != 0:
                return "%s: %s" % (router, out.strip())
        written[router] = new
    return True


def configure(tgen, section_name, input_dict, build):
    """The model path of a helper: the section of every router of input_dict,
    sent now or, with build, at the next load of the router. Returns what the
    helper returns."""
    work = {}
    try:
        for router, data in input_dict.items():
            if section_name in data:
                changes = words.changes_of(section_name, router, data[section_name])
                work[router] = [(section_name, changes)]
    except Refused as err:
        return err.result
    if not build:
        return _load(tgen, work)
    pending = _state(tgen, "policy_statements_pending")
    for router, calls in work.items():
        pending.setdefault(router, []).extend(calls)
    return True


def flush(tgen, routers):
    """Send the changes built for routers (a build), before their classic text.
    Returns (True or the text of the first refusal, the routers that had
    changes)."""
    pending = _state(tgen, "policy_statements_pending")
    work = {r: pending.pop(r) for r in list(routers) if r in pending}
    if not work:
        return True, []
    return _load(tgen, work), sorted(work)
