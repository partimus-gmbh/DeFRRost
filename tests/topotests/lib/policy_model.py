# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The input of create_prefix_lists(), create_route_maps() and
create_bgp_community_lists() (lib/common_config.py) as the data of
mgmtd's modules: frr-filter, frr-route-map with its augments and
frr-bgp-policy.

Each helper call becomes one native edit per router: the helper's module
as mgmtd runs it, changed as the classic commands of the same input
changed it, replaced in one commit. The classic meaning is kept where a
merge would differ from it:

- a prefix-list entry given again replaces the old one (ge and le that
  are no longer given go), a route-map entry given again gains clauses;
- a prefix-list or community list whose last entry is deleted goes;
- a community list entry takes the next sequence after the highest one,
  rounded to a multiple of five, and an entry the list already holds is
  not added again.

Sequence numbers of prefix-lists and route-maps come from the same
numbering as the classic helpers (get_seq_id(), set_seq_id()).

With build=True the changes wait for the next load_config_to_routers()
of the router, which sends them before the classic text.

An input the model does not build raises Refused: the helper returns its
text. tools/bgp-convert/test_policy_helpers.py holds this module against
the classic lines the helpers wrote (tools/bgp-convert/helper_lines.py),
read by the converter.

A test that writes a policy itself builds the data and the paths with the
functions at the end (route_maps(), prefix_list(), at_route_map() and
their siblings), so the format of a policy is written down here alone.
"""

import ipaddress
import json
from copy import deepcopy

from lib.common_config import check_address_types, get_seq_id, set_seq_id
from lib.mgmt_edit import native_edit_result

ROUTE_MAP = "frr-route-map:lib"
FILTER = "frr-filter:lib"
BGP_POLICY = "frr-bgp-policy:bgp-policy"

BGP = "frr-bgp-route-map:"

# The input section of each helper and the module it changes.
SECTIONS = {
    "prefix_lists": FILTER,
    "route_maps": ROUTE_MAP,
    "bgp_community_lists": BGP_POLICY,
}

NOT_BUILT = "not built in the model"


class Refused(Exception):
    """An input the model does not take: result is what the helper
    returns for it (the classic helper's own value where it refuses the
    input itself)."""

    def __init__(self, result):
        super().__init__(result)
        self.result = result


def _unbuilt(what):
    raise Refused("%s: %s" % (what, NOT_BUILT))


def _uint(value, what):
    """value as an unsigned number: an int or its digits. Blanks around the
    digits are dropped, as the command line dropped them."""
    digits = str(value).strip()
    if isinstance(value, bool) or not digits.isdigit():
        raise Refused("%s: %r is not a number" % (what, value))
    return int(digits)


# ------------------------------------------------------------------ input


def prefix_list_changes(router, section):
    "The changes of a router's prefix_lists input."
    changes = []
    for addr_type, prefix_data in section.items():
        if not check_address_types(addr_type):
            continue
        af = "ipv4" if addr_type == "ipv4" else "ipv6"
        for name, items in prefix_data.items():
            for item in items:
                if "action" not in item or "network" not in item:
                    raise Refused("'action' or network' missing in input_dict")
                seqid = item.get("seqid")
                if seqid is None:
                    seqid = get_seq_id("prefix_lists", router, name)
                else:
                    set_seq_id("prefix_lists", router, seqid, name)
                seq = _uint(seqid, "seqid")
                if item.get("delete"):
                    changes.append(("plist-del", af, name, seq))
                    continue
                entry = {"sequence": seq, "action": item["action"]}
                network = item["network"]
                if network == "any":
                    entry["any"] = [None]
                else:
                    try:
                        net = ipaddress.ip_network(network, strict=False)
                    except ValueError:
                        raise Refused("network %r is not a prefix" % (network,))
                    if "ipv%d" % net.version != af:
                        raise Refused("network %s is not %s" % (network, af))
                    entry[af + "-prefix"] = str(net)
                    if item.get("ge"):
                        entry[af + "-prefix-length-greater-or-equal"] = _uint(
                            item["ge"], "ge"
                        )
                    if item.get("le"):
                        entry[af + "-prefix-length-lesser-or-equal"] = _uint(
                            item["le"], "le"
                        )
                changes.append(("plist-put", af, name, entry))
    return changes


def _cond(condition, value):
    return {"condition": condition, "rmap-match-condition": value}


def _set(action, value):
    return {"action": action, "rmap-set-action": value}


def _words(*values):
    return " ".join(" ".join(str(v).split()) for v in values if v)


def _community_string(num, action):
    # bgpd keeps "additive" behind the values
    words = _words(num, action).split()
    additive = "additive" in words
    return " ".join([w for w in words if w != "additive"] + ["additive"] * additive)


def _ipv6_next_hop(value):
    words = str(value).split()
    if words in (["prefer-global"], ["peer-address"]):
        return _set(BGP + "ipv6-" + words[0], {BGP + "preference": True})
    if len(words) == 2 and words[0] == "global":
        return _set(BGP + "ipv6-nexthop-global", {BGP + "ipv6-address": words[1]})
    if len(words) == 2 and words[0] == "local":
        return _set("frr-route-map:ipv6-next-hop", {"ipv6-address": words[1]})
    _unbuilt("set ipv6 nexthop %r" % (value,))


def _sets(set_data):
    """The set-actions of a route-map entry's set input, and the actions
    it takes away."""
    sets, unsets = [], []
    if set_data.get("locPrf"):
        sets.append(
            _set(
                BGP + "set-local-preference",
                {BGP + "local-pref": str(set_data["locPrf"])},
            )
        )
    if set_data.get("metric-type"):
        if set_data["metric-type"] not in ("type-1", "type-2"):
            _unbuilt("set metric-type %r" % (set_data["metric-type"],))
        sets.append(
            _set(
                "frr-ospf-route-map:metric-type",
                {"frr-ospf-route-map:metric-type": str(set_data["metric-type"])},
            )
        )
    if set_data.get("metric"):
        if set_data.get("delete"):
            unsets.append("frr-route-map:set-metric")
        else:
            sets.append(
                _set(
                    "frr-route-map:set-metric",
                    {"value": _uint(set_data["metric"], "set metric")},
                )
            )
    if set_data.get("origin"):
        if set_data["origin"] not in ("egp", "igp", "incomplete"):
            _unbuilt("set origin %r" % (set_data["origin"],))
        sets.append(_set(BGP + "set-origin", {BGP + "origin": set_data["origin"]}))
    as_path = set_data.get("path") or {}
    if as_path.get("as_num") and as_path.get("as_action"):
        action = as_path["as_action"]
        if action not in ("prepend", "exclude"):
            _unbuilt("set as-path %s" % action)
        sets.append(
            _set(
                BGP + "as-path-" + action,
                {BGP + action + "-as-path": _words(as_path["as_num"])},
            )
        )
    community = set_data.get("community") or {}
    if community:
        if not community.get("num"):
            raise Refused(False)
        if community["num"] == "none":
            value = {BGP + "community-none": True}
        else:
            value = {
                BGP
                + "community-string": _community_string(
                    community["num"], community.get("action")
                )
            }
        sets.append(_set(BGP + "set-community", value))
    large = set_data.get("large_community") or {}
    if large:
        if not large.get("num"):
            raise Refused(False)
        if large["num"] == "none":
            value = {BGP + "large-community-none": True}
        else:
            value = {
                BGP
                + "large-community-string": _words(large["num"], large.get("action"))
            }
        sets.append(_set(BGP + "set-large-community", value))
    large_list = set_data.get("large_comm_list") or {}
    if large_list:
        if not (large_list.get("id") and large_list.get("delete")):
            raise Refused(False)
        sets.append(
            _set(
                BGP + "large-comm-list-delete",
                {BGP + "comm-list-name": large_list["id"]},
            )
        )
    ext = set_data.get("extcommunity") or {}
    if ext:
        if not ext.get("rt"):
            raise Refused(False)
        if ext.get("delete"):
            _unbuilt("set extcommunity rt ... delete")
        sets.append(
            _set(
                BGP + "set-extcommunity-rt",
                {BGP + "extcommunity-rt": _words(ext["rt"])},
            )
        )
    if set_data.get("weight"):
        sets.append(
            _set(BGP + "weight", {BGP + "weight": _uint(set_data["weight"], "weight")})
        )
    ipv6 = set_data.get("ipv6") or {}
    if ipv6 and ipv6.get("nexthop"):
        sets.append(_ipv6_next_hop(ipv6["nexthop"]))
    return sets, unsets


def _comm_list(condition, data):
    if "id" not in data:
        raise Refused(False)
    value = {"comm-list-name": data["id"]}
    if data.get("exact_match"):
        value["comm-list-name-exact-match"] = True
    return _cond(BGP + condition, {BGP + "comm-list": value})


def _matches(match_data):
    "The match-conditions of a route-map entry's match input."
    matches = []
    large_list = match_data.get("large_community_list") or {}
    for af in ("ipv4", "ipv6"):
        af_data = match_data.get(af) or {}
        if not af_data:
            continue
        if af_data.get("prefix_lists"):
            matches.append(
                _cond(
                    "frr-route-map:%s-prefix-list" % af,
                    {"list-name": af_data["prefix_lists"]},
                )
            )
        if af_data.get("tag"):
            matches.append(
                _cond(
                    "frr-route-map:match-tag",
                    {"tag": _uint(af_data["tag"], "match tag")},
                )
            )
        # the classic helper takes this one from the family, not the match
        large_list = af_data.get("large_community_list") or {}
    if match_data.get("community_list"):
        matches.append(_comm_list("match-community", match_data["community_list"]))
    if match_data.get("large_community"):
        matches.append(
            _comm_list("match-large-community", match_data["large_community"])
        )
    if large_list:
        matches.append(_comm_list("match-large-community", large_list))
    ext = match_data.get("extcommunity")
    if ext:
        matches.append(
            _comm_list(
                "match-extcommunity", ext if isinstance(ext, dict) else {"id": ext}
            )
        )
    evpn = match_data.get("evpn") or {}
    if evpn.get("route-type"):
        rtype = str(evpn["route-type"])
        matches.append(
            _cond(
                BGP + "evpn-route-type",
                {BGP + "evpn-route-type": EVPN_ROUTE_TYPES.get(rtype, rtype)},
            )
        )
    if evpn.get("vni"):
        matches.append(
            _cond(BGP + "evpn-vni", {BGP + "evpn-vni": _uint(evpn["vni"], "evpn vni")})
        )
    if match_data.get("source-vrf"):
        matches.append(
            _cond(BGP + "source-vrf", {BGP + "source-vrf": match_data["source-vrf"]})
        )
    if match_data.get("metric"):
        matches.append(
            _cond(
                "frr-route-map:match-metric",
                {"metric": _uint(match_data["metric"], "match metric")},
            )
        )
    return matches


def route_map_changes(router, section):
    "The changes of a router's route_maps input."
    changes = []
    for name, items in section.items():
        for item in items:
            if item.get("delete"):
                changes.append(("rmap-del", name))
                continue
            if "action" not in item:
                raise Refused(False)
            seq_id = item.get("seq_id")
            if seq_id is None:
                seq_id = get_seq_id("route_maps", router, name)
            else:
                set_seq_id("route_maps", router, seq_id, name)
            entry = {"sequence": _uint(seq_id, "seq_id"), "action": item["action"]}
            for key in ("continue", "goto"):
                if key in item:
                    if not item[key]:
                        raise Refused(False)
                    entry["exit-policy"] = "goto"
                    entry["goto-value"] = _uint(item[key], key)
            if "call" in item:
                if not item["call"]:
                    raise Refused(False)
                entry["call"] = item["call"]
            unsets = []
            if "set" in item:
                sets, unsets = _sets(item["set"] or {})
                if sets:
                    entry["set-action"] = sets
            if "match" in item:
                matches = _matches(item["match"] or {})
                if matches:
                    entry["match-condition"] = matches
            changes.append(("rmap-put", name, entry))
            for action in unsets:
                changes.append(("rmap-unset", name, entry["sequence"], action))
    return changes


# `match evpn route-type`: the numbers bgpd takes for the names.
EVPN_ROUTE_TYPES = {"1": "ead", "2": "macip", "3": "multicast", "5": "prefix"}

# The values of a standard extcommunity-list: the kind before each value
# and its set in the entry.
EXT_KINDS = {"rt": "route-target", "soo": "route-origin"}


def _ext_values(value):
    """The sets of a standard extcommunity-list entry's value, for
    example "rt 1:1 soo 2:2"."""
    from lib.bgp_model_config import tool_classic

    words = str(value).split()
    if len(words) % 2:
        raise Refused("extcommunity value %r: %s" % (value, NOT_BUILT))
    sets = {}
    for kind, word in zip(words[::2], words[1::2]):
        if kind not in EXT_KINDS:
            raise Refused("extcommunity kind %r: %s" % (kind, NOT_BUILT))
        try:
            case, item = tool_classic._rt(word)
        except tool_classic.Refused as err:
            raise Refused(err.reason)
        items = sets.setdefault(EXT_KINDS[kind], {}).setdefault(case, [])
        if item not in items:
            items.append(item)
    return sets


# The well-known communities of a standard community-list by the names
# bgpd reads, as the model's well-known values. "internet" is 0:0.
WELL_KNOWN = {
    "accept-own": "accept-own",
    "accept-own-nexthop": "accept-own-nexthop",
    "blackhole": "blackhole",
    "graceful-shutdown": "graceful-shutdown",
    "llgr-stale": "llgr-stale",
    "local-AS": "local-as",
    "no-advertise": "no-advertise",
    "no-export": "no-export",
    "no-llgr": "no-llgr",
    "no-peer": "no-peer",
}


def _community_values(value, large):
    """The values of a standard list entry: (communities, well-known)."""
    communities, known = [], []
    for word in str(value).split():
        if not large and word in WELL_KNOWN:
            known.append(WELL_KNOWN[word])
            continue
        if not large and word == "internet":
            word = "0:0"
        parts = word.split(":")
        if len(parts) != (3 if large else 2) or not all(p.isdigit() for p in parts):
            raise Refused("community value %r: %s" % (word, NOT_BUILT))
        keys = (
            ("global-admin", "local-data-1", "local-data-2")
            if large
            else ("global-admin", "local-admin")
        )
        item = dict(zip(keys, map(int, parts)))
        if item not in communities:
            communities.append(item)
    return communities, known


def community_list_changes(section):
    "The changes of a router's bgp_community_lists input."
    changes = []
    for item in section:
        large = item.get("large")
        ctype = item.get("community_type")
        action = item.get("action")
        value = item.get("value") or ""
        if not large and not (ctype and action and value):
            raise Refused(False)
        if ctype not in ("standard", "expanded") or not action or not value:
            raise Refused("a community list entry needs a type, an action and a value")
        entry = {"action": action}
        if ctype == "expanded":
            entry["regex"] = _words(value)
        elif item.get("extended"):
            entry.update(_ext_values(value))
        else:
            communities, known = _community_values(value, large)
            if communities:
                entry["large-community" if large else "community"] = communities
            if known:
                entry["well-known"] = known
        kind = "large-community-list" if large else "community-list"
        if item.get("extended"):
            kind = "extended-community-list"
        op = "clist-del" if item.get("delete") else "clist-put"
        changes.append((op, kind, item.get("name"), ctype, entry))
    return changes


def changes_of(section_name, router, section):
    "The changes of a router's input section of one helper."
    section = deepcopy(section)
    if section_name == "prefix_lists":
        return prefix_list_changes(router, section)
    if section_name == "route_maps":
        return route_map_changes(router, section)
    return community_list_changes(section)


# ---------------------------------------------------------------- changes


def _find(items, **keys):
    for item in items:
        if all(item.get(k) == v for k, v in keys.items()):
            return item
    return None


def _drop_empty(content, kind, obj):
    if not obj.get("entry") and "remark" not in obj:
        content[kind].remove(obj)
        if not content[kind]:
            del content[kind]


def identity(value):
    """An identity of a route-map clause with its module: libyang prints
    the ones of frr-route-map without it."""
    return value if ":" in value else "frr-route-map:" + value


def _clause_key(clause):
    return identity(clause.get("condition") or clause.get("action"))


def _merge_clauses(old, new):
    "old's clauses with new's, a clause of the same key replaced."
    keys = [_clause_key(c) for c in new]
    return [c for c in old if _clause_key(c) not in keys] + new


def _community_set(entry):
    return (
        sorted(json.dumps(c, sort_keys=True) for c in entry.get("community", [])),
        sorted(json.dumps(c, sort_keys=True) for c in entry.get("large-community", [])),
        sorted(entry.get("well-known", [])),
        json.dumps(entry.get("route-target"), sort_keys=True),
        json.dumps(entry.get("route-origin"), sort_keys=True),
        entry.get("regex"),
        entry["action"],
    )


def apply(content, changes):
    """content (the data of one module, without its top node) changed by
    changes, as a new dict."""
    content = deepcopy(content)
    for change in changes:
        op = change[0]
        if op == "plist-put":
            _, af, name, entry = change
            lists = content.setdefault("prefix-list", [])
            obj = _find(lists, type=af, name=name)
            if obj is None:
                obj = {"type": af, "name": name}
                lists.append(obj)
            entries = obj.setdefault("entry", [])
            old = _find(entries, sequence=entry["sequence"])
            if old is not None:
                entries.remove(old)
            entries.append(deepcopy(entry))
        elif op == "plist-del":
            _, af, name, seq = change
            obj = _find(content.get("prefix-list", []), type=af, name=name)
            if obj is None:
                continue
            old = _find(obj.get("entry", []), sequence=seq)
            if old is not None:
                obj["entry"].remove(old)
            _drop_empty(content, "prefix-list", obj)
        elif op == "rmap-put":
            _, name, entry = change
            maps = content.setdefault("route-map", [])
            obj = _find(maps, name=name)
            if obj is None:
                obj = {"name": name}
                maps.append(obj)
            entries = obj.setdefault("entry", [])
            old = _find(entries, sequence=entry["sequence"])
            if old is None:
                entries.append(deepcopy(entry))
                continue
            for key, value in entry.items():
                if key in ("match-condition", "set-action"):
                    old[key] = _merge_clauses(old.get(key, []), deepcopy(value))
                else:
                    old[key] = value
        elif op == "rmap-unset":
            _, name, seq, action = change
            obj = _find(content.get("route-map", []), name=name)
            old = obj and _find(obj.get("entry", []), sequence=seq)
            if old:
                old["set-action"] = [
                    c
                    for c in old.get("set-action", [])
                    if identity(c["action"]) != action
                ]
                if not old["set-action"]:
                    del old["set-action"]
        elif op == "rmap-del":
            _, name = change
            obj = _find(content.get("route-map", []), name=name)
            if obj is not None:
                content["route-map"].remove(obj)
                if not content["route-map"]:
                    del content["route-map"]
        elif op in ("clist-put", "clist-del"):
            _, kind, name, ctype, entry = change
            lists = content.setdefault(kind, [])
            obj = _find(lists, name=name)
            if obj is None and op == "clist-del":
                if not lists:
                    del content[kind]
                continue
            if obj is None:
                obj = {"name": name, "type": ctype, "entry": []}
                lists.append(obj)
            elif obj["type"] != ctype:
                raise Refused("%s %s is %s, not %s" % (kind, name, obj["type"], ctype))
            entries = obj.setdefault("entry", [])
            same = [e for e in entries if _community_set(e) == _community_set(entry)]
            if op == "clist-del":
                for old in same:
                    entries.remove(old)
                _drop_empty(content, kind, obj)
            elif not same:
                top = max([e["sequence"] for e in entries] + [0])
                entries.append(dict(sequence=(top // 5) * 5 + 5, **deepcopy(entry)))
    return content


# ---------------------------------------------------------------- loading


def running(node, module):
    "The data of module in mgmtd's running datastore of node, {} for none."
    out = node.vtysh_cmd(
        "show mgmt datastore-contents running xpath /%s json" % module
    ).strip()
    if out in ("", "(null)", "{}"):
        return {}
    return json.loads(out).get(module, {})


def _pending(tgen):
    if not hasattr(tgen, "policy_model_pending"):
        tgen.policy_model_pending = {}
    return tgen.policy_model_pending


def _load(tgen, work):
    """Send work, {router: [(section name, changes)]}, one edit per router
    and module. True, or the text of the first refusal."""
    for router, calls in work.items():
        node = tgen.routers()[router]
        modules = {}
        for section_name, changes in calls:
            modules.setdefault(SECTIONS[section_name], []).extend(changes)
        for module, changes in modules.items():
            old = running(node, module)
            try:
                new = apply(old, changes)
            except Refused as err:
                return "%s: %s" % (router, err.result)
            if new == old:
                continue
            if new:
                status, out = native_edit_result(
                    node, "replace", "/" + module, {module: new}
                )
            else:
                status, out = native_edit_result(node, "remove", "/" + module)
            if status != 0:
                return "%s: %s" % (router, out.strip())
    return True


def configure(tgen, section_name, input_dict, build):
    """The model path of a helper: the section of every router of
    input_dict, sent now or, with build, at the next load of the router.
    Returns what the helper returns."""
    work = {}
    try:
        for router, data in input_dict.items():
            if section_name not in data:
                continue
            work[router] = [
                (section_name, changes_of(section_name, router, data[section_name]))
            ]
    except Refused as err:
        return err.result
    if build:
        pending = _pending(tgen)
        for router, calls in work.items():
            pending.setdefault(router, []).extend(calls)
        return True
    return _load(tgen, work)


def flush(tgen, routers):
    """Send the changes built for routers (a build), before their classic
    text. Returns (True or the text of the first refusal, the routers
    that had changes)."""
    pending = _pending(tgen)
    work = {r: pending.pop(r) for r in list(routers) if r in pending}
    if not work:
        return True, []
    return _load(tgen, work), sorted(work)


# ------------------------------------------- the policy a test writes itself

# The paths of the three roots.
ROUTE_MAPS = "/" + ROUTE_MAP
FILTERS = "/" + FILTER
# the same path, for an edit of IPv4 and IPv6 access lists alone
ACCESS_LISTS = FILTERS
BGP_LISTS = "/" + BGP_POLICY

RMAP = "frr-route-map:"
OSPF = "frr-ospf-route-map:"
OSPF6 = "frr-ospf6-route-map:"
PIM = "frr-pim-route-map:"
ZEBRA = "frr-zebra-route-map:"

# The clauses of a route-map entry by name: the module and the leaf of the value.
MATCHES = {
    "as-path-list": (BGP, "list-name"),
    "aspa": (BGP, None),
    "evpn-default-route": (BGP, "evpn-default-route"),
    "evpn-l2vni": (BGP, "evpn-l2vni"),
    "evpn-l3vni": (BGP, "evpn-l3vni"),
    "evpn-route-type": (BGP, "evpn-route-type"),
    "evpn-rt2-mpls-label1": (BGP, "evpn-rt2-mpls-label1"),
    "evpn-rt2-mpls-label2": (BGP, "evpn-rt2-mpls-label2"),
    "evpn-rt5-mpls-label": (BGP, "evpn-rt5-mpls-label"),
    "evpn-vni": (BGP, "evpn-vni"),
    "ipv4-address-list": (RMAP, "list-name"),
    "ipv4-multicast-group-prefix-list": (PIM, "list-name"),
    "ipv4-next-hop-prefix-list": (RMAP, "list-name"),
    "ipv4-nexthop": (BGP, "ipv4-address"),
    "ipv4-prefix-list": (RMAP, "list-name"),
    "ipv6-multicast-group-prefix-list": (PIM, "list-name"),
    "ipv6-prefix-list": (RMAP, "list-name"),
    "mac-address-list": (BGP, "list-name"),
    "match-as-path-count": (BGP, "as-path-count"),
    "match-community": (BGP, "comm-list"),
    "match-community-limit": (BGP, "community-limit"),
    "match-extcommunity": (BGP, "comm-list"),
    "match-extcommunity-limit": (BGP, "extcommunity-limit"),
    "match-large-community": (BGP, "comm-list"),
    "match-metric": (RMAP, "metric"),
    "match-tag": (RMAP, "tag"),
    "match-vpn-dataplane": (BGP, "vpn-dataplane"),
    "multicast-source-interface": (PIM, "multicast-source-interface"),
    "peer": (BGP, "peer-ipv4-address"),
    "rpki": (BGP, "rpki"),
    "rpki-extcommunity": (BGP, "rpki-extcommunity"),
    "source-protocol": (BGP, "source-protocol"),
}
SETS = {
    "aigp-metric": (BGP, "aigp-metric"),
    "as-path-exclude": (BGP, "exclude-as-path"),
    "as-path-prepend": (BGP, "prepend-as-path"),
    "as-path-replace": (BGP, "replace-as-path"),
    "comm-list-add": (BGP, "comm-list-name-add"),
    "comm-list-delete": (BGP, "comm-list-name-delete"),
    "comm-list-replace": (BGP, "comm-list-name-replace"),
    "extended-comm-list-delete": (BGP, "comm-list-name"),
    "forwarding-address": (OSPF6, "ipv6-address"),
    "ipv4-next-hop": (RMAP, "ipv4-address"),
    "ipv6-next-hop": (RMAP, "ipv6-address"),
    "ipv6-nexthop-global": (BGP, "ipv6-address"),
    "ipv6-peer-address": (BGP, "preference"),
    "ipv6-prefer-global": (BGP, "preference"),
    "large-comm-list-delete": (BGP, "comm-list-name"),
    "metric-type": (OSPF, "metric-type"),
    "set-community": (BGP, "community-string"),
    "set-evpn-gateway-ip-ipv4": (BGP, "evpn-gateway-ip-ipv4"),
    "set-evpn-gateway-ip-ipv6": (BGP, "evpn-gateway-ip-ipv6"),
    "set-evpn-l2vni": (BGP, "evpn-l2vni"),
    "set-evpn-l3vni": (BGP, "evpn-l3vni"),
    "set-evpn-rt2-mpls-label1": (BGP, "evpn-rt2-mpls-label1"),
    "set-evpn-rt2-mpls-label2": (BGP, "evpn-rt2-mpls-label2"),
    "set-evpn-rt5-mpls-label": (BGP, "evpn-rt5-mpls-label"),
    "set-extcommunity-color": (BGP, "extcommunity-color"),
    "set-extcommunity-evpn-rmac": (BGP, "extcommunity-evpn-rmac"),
    "set-extcommunity-lb": (BGP, "extcommunity-lb"),
    "set-extcommunity-none": (BGP, "extcommunity-none"),
    "set-extcommunity-rt": (BGP, "extcommunity-rt"),
    "set-extcommunity-soo": (BGP, "extcommunity-soo"),
    "set-large-community": (BGP, "large-community-string"),
    "set-local-preference": (BGP, "local-pref"),
    "set-metric": (RMAP, "value"),
    "set-origin": (BGP, "origin"),
    "set-sr-te-color": (RMAP, "policy"),
    "src-address": (ZEBRA, "ipv4-src-address"),
    "table": (BGP, "table"),
    "weight": (BGP, "weight"),
}


def _value(clauses, name, value, leaves):
    "The value of a clause: of its usual leaf, or each leaf by its name."
    module, leaf = clauses[name]
    prefix = "" if module == RMAP else module
    data = {prefix + key.replace("_", "-"): v for key, v in leaves.items()}
    if value is not None:
        data[prefix + leaf] = value
    return data


def condition(identity, values):
    "A condition by its identity in the model, with the leaves it takes."
    return _cond(identity, values)


def change(identity, values):
    "A change by its identity in the model, with the leaves it takes."
    return _set(identity, values)


def value_of(clause):
    "What a condition or a change of an entry that was read holds."
    return clause.get("rmap-match-condition") or clause.get("rmap-set-action") or {}


def match_name(name):
    "The name of a condition in the model, as a show command gives it too."
    return MATCHES[name][0] + name


def action_name(name):
    "The name of a change in the model, as a show command gives it too."
    return SETS[name][0] + name


def match(name, value=None, **leaves):
    "A condition of a route-map entry."
    return _cond(match_name(name), _value(MATCHES, name, value, leaves))


def match_list(name, comm_list, **modifiers):
    "A condition on a community list: exact_match=True, any=True."
    data = {"comm-list-name": comm_list}
    for key, value in modifiers.items():
        data["comm-list-name-" + key.replace("_", "-")] = value
    return match(name, data)


def action(name, value=None, **leaves):
    "A change a route-map entry makes."
    return _set(action_name(name), _value(SETS, name, value, leaves))


def entry(sequence, verdict=None, matches=None, actions=None, **values):
    """An entry of a route-map or a list: permit or deny, its conditions and
    changes, and what else it holds by name."""
    data = {"sequence": sequence}
    if verdict is not None:
        data["action"] = verdict
    if matches is not None:
        data["match-condition"] = matches
    if actions is not None:
        data["set-action"] = actions
    data.update({key.replace("_", "-"): value for key, value in values.items()})
    return data


def prefix(sequence, verdict, network, ge=None, le=None):
    'An entry of a prefix-list or an access-list with a prefix or "any".'
    if network == "any":
        return entry(sequence, verdict, any=[None])
    family = "ipv6" if ":" in network else "ipv4"
    data = {family + "-prefix": network}
    if ge is not None:
        data[family + "-prefix-length-greater-or-equal"] = ge
    if le is not None:
        data[family + "-prefix-length-lesser-or-equal"] = le
    return entry(sequence, verdict, **data)


def route_map(name, *entries, **values):
    "A route-map with entries and what else it holds by name."
    data = {"name": name}
    if entries or not values:
        data["entry"] = list(entries)
    data.update({key.replace("_", "-"): value for key, value in values.items()})
    return data


def prefix_list(family, name, *entries):
    return {"type": family, "name": name, "entry": list(entries)}


def access_list(family, name, *entries):
    return {"type": family, "name": name, "entry": list(entries)}


def filter_list(kind, family, name, *entries):
    "A list of kind: prefix-list or access-list."
    build = {"prefix-list": prefix_list, "access-list": access_list}[kind]
    return build(family, name, *entries)


def as_path_list(name, *entries):
    return {"name": name, "entry": list(entries)}


def community_list(name, *entries, form=None):
    """Also a large or an extended one: bgp_lists() says which. form is
    "standard" or "expanded"."""
    data = {"name": name, "entry": list(entries)}
    if form is not None:
        data["type"] = form
    return data


def route_maps(*maps):
    "The data of a merge at ROUTE_MAPS."
    return {ROUTE_MAP: {"route-map": list(maps)}}


def _lists(root, lists):
    return {
        root: {key: value for key, value in lists.items() if value is not None},
    }


def filters(prefix_lists=None, access_lists=None):
    "The data of a merge at FILTERS."
    return _lists(FILTER, {"prefix-list": prefix_lists, "access-list": access_lists})


def bgp_lists(
    as_path=None,
    community=None,
    large_community=None,
    extended_community=None,
    community_alias=None,
    large_community_alias=None,
):
    "The data of a merge at BGP_LISTS."
    return _lists(
        BGP_POLICY,
        {
            "as-path-list": as_path,
            "community-list": community,
            "large-community-list": large_community,
            "extended-community-list": extended_community,
            "community-alias": community_alias,
            "large-community-alias": large_community_alias,
        },
    )


# The root that holds each kind of list or map.
KINDS = {
    "route-map": ROUTE_MAP,
    "prefix-list": FILTER,
    "access-list": FILTER,
    "as-path-list": BGP_POLICY,
    "community-list": BGP_POLICY,
    "large-community-list": BGP_POLICY,
    "extended-community-list": BGP_POLICY,
    "community-alias": BGP_POLICY,
    "large-community-alias": BGP_POLICY,
}


def of_kind(kind, *objects):
    "The data of a merge at the root that holds objects of kind."
    return {KINDS[kind]: {kind: list(objects)}}


def _named(kind, node):
    "The name of node in a tree that starts below the root that holds kind."
    return "%s:%s" % (KINDS[kind].split(":")[0], node)


def alone(kind, *objects):
    "The data of a merge or replace at the path of one list of kind itself."
    return {_named(kind, kind): list(objects)}


def entry_alone(kind, data):
    "The data of a merge at the path of one entry of a list of kind."
    return {_named(kind, "entry"): [data]}


def together(*data):
    "The data of several of them, for one edit at the root."
    return {key: value for part in data for key, value in part.items()}


def _at(root, kind, keys, sequence):
    path = "%s/%s" % (root, kind)
    path += "".join("[%s='%s']" % item for item in keys)
    if sequence is not None:
        path += "/entry[sequence='%s']" % sequence
    return path


def at_route_map(name, sequence=None):
    return _at(ROUTE_MAPS, "route-map", [("name", name)], sequence)


def at_match(name, sequence, condition):
    return "%s/match-condition[condition='%s']" % (
        at_route_map(name, sequence),
        match_name(condition),
    )


def at_action(name, sequence, change):
    return "%s/set-action[action='%s']" % (
        at_route_map(name, sequence),
        action_name(change),
    )


def at_prefix_list(family, name, sequence=None):
    return _at(FILTERS, "prefix-list", [("type", family), ("name", name)], sequence)


def at_access_list(family, name, sequence=None):
    return _at(FILTERS, "access-list", [("type", family), ("name", name)], sequence)


def at_filter_list(kind, family, name, sequence=None):
    at = {"prefix-list": at_prefix_list, "access-list": at_access_list}[kind]
    return at(family, name, sequence)


def at_as_path_list(name, sequence=None):
    return _at(BGP_LISTS, "as-path-list", [("name", name)], sequence)


def at_community_list(name, sequence=None, kind="community-list"):
    return _at(BGP_LISTS, kind, [("name", name)], sequence)


def at_community_alias(admin, local):
    keys = [("global-admin", admin), ("local-admin", local)]
    return _at(BGP_LISTS, "community-alias", keys, None)


def at_every(kind):
    "The path of all lists or maps of kind."
    return "/%s/%s" % (KINDS[kind], kind)


def words_at_prefix_list(family, name, sequence=None):
    "A prefix-list or its entry in a line of the MD-CLI, below /configure."
    words = '%s prefix-list %s "%s"' % (FILTER, family, name)
    return words if sequence is None else "%s entry %d" % (words, sequence)


# ---------------------------------------------- the policy a test reads back
#
# data is a whole tree, as datastore() gives it, what running() gives of the
# one root, or what datastore() gives at the path of one list.


def listed(data, kind):
    "The lists or maps of kind."
    inside = data.get(KINDS[kind], data)
    return inside[kind] if kind in inside else inside.get(_named(kind, kind), [])


def names(data, kind):
    "The names of the lists or maps of kind, sorted."
    return sorted(obj["name"] for obj in listed(data, kind))


def entries(data, kind, name):
    "The entries of list or map name, None when it is not there."
    for obj in listed(data, kind):
        if obj["name"] == name:
            return obj.get("entry", [])
    return None


def sequences(data, kind, name):
    "The sequence numbers of list or map name, None when it is not there."
    found = entries(data, kind, name)
    return None if found is None else sorted(e["sequence"] for e in found)


def entry_at(data, kind, name, sequence):
    "An entry of list or map name, None when it is not there."
    for found in entries(data, kind, name) or []:
        if found["sequence"] == sequence:
            return found
    return None


def match_names(data):
    "The conditions of a route-map entry by their names in the model."
    return [identity(c["condition"]) for c in data.get("match-condition", [])]


def action_names(data):
    "The changes of a route-map entry by their names in the model."
    return [identity(c["action"]) for c in data.get("set-action", [])]


def match_values(data, name):
    "What each condition name of a route-map entry holds."
    return [
        value_of(c)
        for c in data.get("match-condition", [])
        if identity(c["condition"]) == match_name(name)
    ]


def action_values(data, name):
    "What each change name of a route-map entry holds."
    return [
        value_of(c)
        for c in data.get("set-action", [])
        if identity(c["action"]) == action_name(name)
    ]


def drop(data, kind, *gone):
    "Take the lists or maps of kind named in gone out of data."
    kept = [obj for obj in listed(data, kind) if obj["name"] not in gone]
    data.get(KINDS[kind], data)[kind] = kept
