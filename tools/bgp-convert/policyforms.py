# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The modules that name a routing policy, in the form for /policy.

yang/policy/ holds them, beside the live ones in yang/. No daemon loads
them. expected() makes the tree of the new form out of the live module, so
that a change of the live one which the new one lacks is found.
"""

import re

import yangtree

FORMS = "policy"

# the daemons behind these take their configuration from mgmtd, which
# refuses a name that is not there
STRICT = ("frr-bgp", "frr-router", "frr-services")
LOOSE = ("frr-gmp", "frr-isisd", "frr-ospfd", "frr-pim", "frr-pim-rp")
MODULES = ("frr-filter",) + STRICT + LOOSE

CHAIN_MAX = "16"

POLICY_REF = ("route-map-ref", "frr-route-map:route-map-ref")
PREFIX_REF = ("prefix-list-ref", "plist-ref")
AS_PATH_REF = ("as-path-list-ref",)
GONE_TYPEDEFS = POLICY_REF + PREFIX_REF + AS_PATH_REF
GONE_IMPORTS = ("frr-route-map", "frr-bgp-policy")

# a flowspec rule is not filtered by a prefix list: bgpd refuses the leaves
NOT_CARRIED = {("frr-bgp", "peer-af-flowspec")}

NEW_DEFAULTS = {("frr-bgp", "apply-outbound-set-actions"): "true"}

# leaves with a description of their own: what a policy can set is another
OWN_WORDS = {("frr-bgp", "apply-outbound-set-actions"), ("frr-services", "gateway-ip")}


def new_name(name):
    "The name of a binding of today in the new modules."
    return re.sub(r"route-map$", "policy", name)


def new_words(text):
    """A text of the model with the words of /policy, its spaces folded."""
    for old, new in (
        ("route-maps", "policies"),
        ("Route-maps", "Policies"),
        ("route-map", "policy"),
        ("Route-map", "Policy"),
        ("route map", "policy"),
        ("Route map", "Policy"),
        ("prefix-list", "prefix list"),
        ("set actions", "actions"),
        ("set clauses", "actions"),
    ):
        text = re.sub(r"(?<![\w-])%s(?![\w-])" % old, new, text)
    text = re.sub(r"(?<=[\w-])route-map(?![\w-])", "policy", text)
    return " ".join(text.split())


def _must(arg):
    return re.sub(r"route-map(?![\w-])", "policy", " ".join(arg.split()))


def _binding(module, leaf, around):
    "leaf, which names a policy or a list, in its new form."
    ref = leaf.one("type").arg
    new = leaf.copy()
    kept = [c for c in new.children if c.keyword not in ("type", "mandatory")]
    make = yangtree.make
    strict = module in STRICT
    if ref in POLICY_REF:
        new.arg = new_name(leaf.arg)
        if not strict:
            new.children = [make("type", "frr-policy:loose-policy-ref")] + kept
            return new
        new.keyword = "leaf-list"
        new.children = [make("type", "frr-policy:policy-ref")] + kept
        new.children.append(make("ordered-by", "user"))
        new.children.append(make("max-elements", CHAIN_MAX))
        if leaf.one("mandatory") is not None:
            new.children.append(make("min-elements", "1"))
        return new
    if ref in AS_PATH_REF:
        new.children = [make("type", "frr-policy:as-path-list-ref")] + kept
        return new
    kind = make("type", "frr-policy:%sprefix-list-ref" % ("" if strict else "loose-"))
    if around.arg == "mcast-rpf-lookup":
        # a key: the empty text says that no list is given
        empty = make("type", "string", make("length", "0"))
        kind = make("type", "union", kind, empty)
    new.children = [kind] + kept
    return new


def names_policy(stmt):
    kind = stmt.one("type")
    return stmt.keyword == "leaf" and kind is not None and kind.arg in GONE_TYPEDEFS


def _filter_gone(stmt, around):
    "What leaves frr-filter: the prefix lists and the MAC lists."
    return (
        (stmt.keyword == "list" and stmt.arg == "prefix-list")
        or (stmt.keyword == "case" and stmt.arg == "mac")
        or (stmt.keyword == "enum" and stmt.arg == "mac")
        or (stmt.keyword == "import" and stmt.arg == "ietf-yang-types")
    )


def gone(module, stmt, around):
    "Whether stmt of a live module is not in the new form."
    if stmt.keyword == "typedef" and stmt.arg in GONE_TYPEDEFS:
        return True
    if stmt.keyword == "import" and stmt.arg in GONE_IMPORTS:
        return True
    if module == "frr-filter" and _filter_gone(stmt, around):
        return True
    if (module, around.arg) in NOT_CARRIED and stmt.arg in (
        "import-prefix-list",
        "export-prefix-list",
    ):
        return True
    # the lists of both families are one kind, the type of a list is gone
    return stmt.keyword == "refine" and stmt.arg.endswith("-prefix-list")


def expected(module, live):
    "The new form of a live module, as a tree."

    def build(stmt, around):
        if names_policy(stmt):
            new = _binding(module, stmt, around)
        else:
            new = stmt.copy()
        new.children = [
            build(c, stmt) for c in new.children if not gone(module, c, stmt)
        ]
        if stmt.keyword == "leaf" and (module, stmt.arg) in NEW_DEFAULTS:
            new.one("default").arg = NEW_DEFAULTS[(module, stmt.arg)]
        if new.keyword == "leaf" and new.arg == "set-only-route-map":
            new.arg = new_name(new.arg)
        if new.keyword == "must":
            new.arg = _must(new.arg)
        elif new.keyword in ("description", "error-message"):
            new.arg = new_words(new.arg)
        return new

    tree = build(live, yangtree.make("file"))
    if module != "frr-filter":
        tree.children.append(
            yangtree.make("import", "frr-policy", yangtree.make("prefix", "frr-policy"))
        )
    return tree


def _key(stmt):
    return (stmt.keyword, stmt.arg or "")


def differences(module, want, got, where=""):
    """Where the tree got is not want: a line each. The order of the
    statements does not count but for the values of an enumeration and the
    members of a union, and a binding describes itself."""
    out = []
    here = "%s/%s" % (where, want.arg or want.keyword)
    free = names_new(want) or (module, want.arg) in OWN_WORDS
    lists = []
    for stmt in (want, got):
        kids = [c for c in stmt.children if c.keyword not in ("revision", "reference")]
        if free:
            kids = [c for c in kids if c.keyword != "description"]
        lists.append(kids)
    left = list(lists[1])
    for child in lists[0]:
        match = None
        for other in left:
            if _key(_folded(other)) == _key(_folded(child)):
                match = other
                break
        if match is None:
            out.append("%s: no %s %s" % (here, child.keyword, child.arg))
            continue
        left.remove(match)
        out += differences(module, child, match, here)
    out += ["%s: also %s %s" % (here, c.keyword, c.arg) for c in left]
    if want.arg in ("enumeration", "union") and not out:
        names = [[_key(c) for c in kids] for kids in lists]
        if names[0] != names[1]:
            out.append("%s: in another order" % here)
    return out


def _folded(stmt):
    if stmt.keyword not in ("description", "error-message", "must"):
        return stmt
    return yangtree.make(stmt.keyword, " ".join(stmt.arg.split()))


def names_new(stmt):
    "Whether stmt of a new module names a policy or a list of /policy."
    kind = stmt.one("type")
    if stmt.keyword not in ("leaf", "leaf-list") or kind is None:
        return False
    kinds = [kind] + kind.children
    return any((k.arg or "").startswith("frr-policy:") for k in kinds)
