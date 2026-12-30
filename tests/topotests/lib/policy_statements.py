# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The data of /policy (frr-policy) for a test: policies, the lists they ask, the
paths of both, and what a test reads back.

An object is the dict that mgmtd takes, so a test can write any leaf of the
module. The builders here spare what every object repeats:

    policy(
        prefix_list("LAN", "10.0.0.0/24", ("10.1.0.0/16", "orlonger")),
        statement(
            "METRIC",
            entry("lan", {"prefix-list": "LAN"}, {"metric": {"set": 5}}),
            entry("rest", {}, "reject"),
        ),
    )

is the data of an edit at ROOT. An object knows its kind by its builder:
listed() makes one of the kinds without a builder.

An access list is no part of /policy. It stands in frr-filter, at ACCESS_LISTS.
"""

import json
from copy import deepcopy

from lib.mgmt_edit import native_edit_result

POLICY = "frr-policy:policy"
ROOT = "/" + POLICY
ACCESS = "frr-filter:lib"
ACCESS_LISTS = "/" + ACCESS

# --------------------------------------------------------------- objects


class Object(dict):
    "An object of /policy with the name of the list that holds it."

    def __init__(self, kind, name, **leaves):
        super().__init__(name=name)
        self.kind = kind
        self.update({key.replace("_", "-"): held for key, held in leaves.items()})


def listed(kind, name, **leaves):
    """An object of any kind: listed("mac-list", "M", mac=[{"address": ...}]).
    An underscore in the name of a leaf stands for a hyphen."""
    return Object(kind, name, **leaves)


def entry(name, conditions, action="accept"):
    """An entry of a policy. conditions is what stands below from, {} for an
    entry that every route meets. action is a type alone, or what stands below
    action, where the type is accept unless it is given."""
    if isinstance(action, str):
        action = {"type": action}
    made = {"name": str(name), "action": {"type": "accept", **action}}
    if conditions:
        made["from"] = conditions
    return made


def statement(name, *entries, default=None):
    """A policy. default is its default-action as entry() takes an action, None
    for a policy that leaves the other routes to the next one of the chain."""
    leaves = {}
    if entries:
        leaves["entry"] = list(entries)
    if default is not None:
        leaves["default-action"] = entry("", {}, default)["action"]
    return Object("policy-statement", name, **leaves)


def prefix(network, kind="exact", low=None, high=None):
    """An entry of a prefix list: exact, orlonger, longer, through with the
    longest length it takes, or range with the shortest and the longest."""
    made = {"ip-prefix": network, "type": kind}
    if kind == "through":
        low, high = high, low
    if low is not None:
        made["min-length"] = low
    if high is not None:
        made["max-length"] = high
    return made


def prefix_list(name, *prefixes):
    """A prefix list, of both families. A prefix is the network alone for the
    very same prefix, or a tuple of what prefix() takes."""
    made = [prefix(p) if isinstance(p, str) else prefix(*p) for p in prefixes]
    return Object("prefix-list", name, **({"prefix": made} if made else {}))


def as_path_list(name, *entries):
    "An AS path list of (entry name, permit or deny, regular expression)."
    keys = ("name", "action", "regular-expression")
    made = [dict(zip(keys, (str(e[0]), *e[1:]))) for e in entries]
    return Object("as-path-list", name, **({"entry": made} if made else {}))


def communities(text):
    """The leaves of community values: "64500:1 64500:2 no-export", the way a
    list, a set, an add and a remove take them."""
    held = {}
    for word in text.split():
        admin, colon, local = word.partition(":")
        if colon:
            value = {"global-admin": int(admin), "local-admin": int(local)}
            held.setdefault("community", []).append(value)
        else:
            held.setdefault("well-known", []).append(word)
    return held


def large_communities(text):
    'The leaves of large community values: "64500:1:1 64500:1:2".'
    keys = ("global-admin", "local-data-1", "local-data-2")
    made = [dict(zip(keys, map(int, word.split(":")))) for word in text.split()]
    return {"large-community": made}


def community_list(name, text):
    "A community list of the values that communities() takes."
    return Object("community-list", name, **communities(text))


def large_community_list(name, text):
    "A large community list of the values that large_communities() takes."
    return Object("large-community-list", name, **large_communities(text))


def regex_list(kind, name, *patterns):
    'A list of patterns: regex_list("community-regex-list", "C", "^64500:").'
    return Object(kind, name, regular_expression=list(patterns))


def policy(*objects):
    "The data of an edit at ROOT that holds objects."
    tree = {}
    for held in objects:
        tree.setdefault(held.kind, []).append(dict(held))
    return {POLICY: tree}


def alone(held):
    "The data of an edit at the path of one object, at(kind, name)."
    return {"frr-policy:" + held.kind: [dict(held)]}


def entry_alone(held):
    "The data of an edit at the path of one entry, at(kind, name, entry)."
    return {"frr-policy:entry": [held]}


# ----------------------------------------------------------------- paths


def at(kind, name=None, entry_name=None):
    "The path of all objects of a kind, of one, or of an entry of one."
    path = "%s/%s" % (ROOT, kind)
    if name is not None:
        path += "[name='%s']" % name
    if entry_name is not None:
        path += "/entry[name='%s']" % entry_name
    return path


def at_statement(name, entry_name=None):
    return at("policy-statement", name, entry_name)


def at_prefix_list(name, network=None, kind="exact"):
    "The path of a prefix list, or of one prefix in it."
    path = at("prefix-list", name)
    if network is not None:
        path += "/prefix[ip-prefix='%s'][type='%s']" % (network, kind)
    return path


def written(held):
    "The edit that makes the object what held says, whatever it was before."
    return "replace", at(held.kind, held["name"]), alone(held)


def rebind(path, leaf, data):
    """The edits that merge data at path and first take away what the leaf-list
    leaf below path binds: a merge alone puts a policy behind the bound ones."""
    return [("remove", path + leaf, None), ("merge", path, data)]


# ---------------------------------------------------------- access lists


def access_list(family, name, *entries):
    """An IPv4 or IPv6 access list of (sequence, permit or deny, what it takes):
    a network, any, or the leaves of the entry as a dict."""
    made = []
    for sequence, verdict, network in entries:
        held = {"sequence": sequence, "action": verdict}
        if isinstance(network, dict):
            held.update(network)
        elif network == "any":
            held["any"] = [None]
        else:
            held["%s-prefix" % family] = network
        made.append(held)
    return {"type": family, "name": name, "entry": made}


def access_lists(*lists):
    "The data of an edit at ACCESS_LISTS."
    return {ACCESS: {"access-list": list(lists)}}


def at_access_list(family, name, sequence=None):
    path = "%s/access-list[type='%s'][name='%s']" % (ACCESS_LISTS, family, name)
    return path if sequence is None else "%s/entry[sequence='%s']" % (path, sequence)


# ---------------------------------------------- the policy a test reads back


def running(node, module=POLICY):
    "What stands below /policy in the running configuration, {} for nothing."
    out = node.vtysh_cmd(
        "show mgmt datastore-contents running xpath /%s json" % module
    ).strip()
    if out in ("", "(null)", "{}"):
        return {}
    return json.loads(out).get(module, {})


def names(tree, kind):
    "The names of the objects of a kind in what running() gave, sorted."
    return sorted(held["name"] for held in tree.get(kind, []))


def found(tree, kind, name, entry_name=None):
    "The object, or an entry of it. None when it is not there."
    for held in tree.get(kind, []):
        if held["name"] == name:
            if entry_name is None:
                return held
            inside = held.get("entry", [])
            return next((e for e in inside if e["name"] == str(entry_name)), None)
    return None


def entries(tree, kind, name):
    "The names of the entries of an object in their order, None without it."
    held = found(tree, kind, name)
    return None if held is None else [e["name"] for e in held.get("entry", [])]


def networks(tree, name):
    "The networks of a prefix list, sorted, None when it is not there."
    held = found(tree, "prefix-list", name)
    if held is None:
        return None
    return sorted(p["ip-prefix"] for p in held.get("prefix", []))


# ------------------------------------ the helpers of lib/common_config.py


def exchanged(tree, new, gone=()):
    """tree, what stands below /policy, with the objects of new in the place of
    those of the same names, and without the (kind, name) of gone."""
    out = deepcopy(tree)
    away = set(gone)
    away |= {(kind, held["name"]) for kind, objects in new.items() for held in objects}
    for kind in out:
        out[kind] = [held for held in out[kind] if (kind, held["name"]) not in away]
    for kind, objects in new.items():
        out.setdefault(kind, []).extend(deepcopy(objects))
    return {kind: objects for kind, objects in out.items() if objects}


def _send(node, new, gone=()):
    "True, or the text of the refusal."
    tree = running(node)
    wanted = exchanged(tree, new, gone)
    if wanted == tree:
        return True
    if wanted:
        status, out = native_edit_result(node, "replace", ROOT, {POLICY: wanted})
    else:
        status, out = native_edit_result(node, "remove", ROOT)
    return True if status == 0 else "%s: %s" % (node.name, out.strip())


def _pending(tgen):
    if not hasattr(tgen, "policy_pending"):
        tgen.policy_pending = {}
    return tgen.policy_pending


def configure(tgen, input_dict, build=False):
    """Write the policy of each router of input_dict, {router: {"policy": what
    stands below /policy}}, in one edit for each router. An object takes the
    place of the one of its name. With build it is sent at the next load of the
    router. True, or the text of the first refusal."""
    for router, data in input_dict.items():
        new = data.get("policy")
        if not new:
            continue
        if build:
            held = _pending(tgen).get(router, {})
            _pending(tgen)[router] = exchanged(held, new)
            continue
        result = _send(tgen.routers()[router], new)
        if result is not True:
            return result
    return True


def delete(tgen, input_dict):
    """Delete the objects of input_dict, {router: {kind: names}}. True, or the
    text of the first refusal."""
    for router, kinds in input_dict.items():
        gone = [(kind, name) for kind, held in kinds.items() for name in held]
        result = _send(tgen.routers()[router], {}, gone)
        if result is not True:
            return result
    return True


def flush(tgen, routers):
    """Send what was built for routers, before their text. True, or the text of
    the first refusal."""
    for router in routers:
        new = _pending(tgen).pop(router, None)
        if new:
            result = _send(tgen.routers()[router], new)
            if result is not True:
                return result
    return True
