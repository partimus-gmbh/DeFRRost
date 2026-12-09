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
