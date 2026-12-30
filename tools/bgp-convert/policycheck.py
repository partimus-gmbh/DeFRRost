# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Whether a commit takes a policy where it is bound: the rules of
lib/policy_check.c, asked for what the converter wrote.

The leaves that a place refuses come out of the table that the check of the
commit is held to. The rest is written here again, and
tests/tools/test_policy_check_same.py holds it to the program of the check.
"""

import ipaddress

import policyplaces

EVPN = "l2vpn-evpn"
DEPTH = 10
OSPF_METRIC_MAX = 16777215
ISIS_METRIC_MAX = 4261412864
IGP = {
    "ospf-redistribute": OSPF_METRIC_MAX,
    "ospf-default-originate": OSPF_METRIC_MAX,
    "ospf6-redistribute": OSPF_METRIC_MAX,
    "isis-redistribute": ISIS_METRIC_MAX,
}
MAC_IP_FIELDS = {"l2vni", "rt2-mpls-label1", "rt2-mpls-label2"}
DECIDES = ("accept", "reject")


class NotTaken(Exception):
    """The refusal: the policy, its entry or None, the leaf that the place
    refuses or None, and the reason."""

    def __init__(self, policy, entry, reason, leaf=None):
        where = 'policy "%s"' % policy
        if entry is not None:
            where += ', entry "%s"' % entry
        super().__init__("%s: %s" % (where, reason))
        self.entry = entry
        self.reason = reason
        self.leaf = leaf


def _is_ipv6(text):
    return ":" in text


def _is_no_source(text):
    address = ipaddress.ip_address(text)
    if address.version == 4:
        return address.is_unspecified or address.is_link_local
    return (
        address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
    )


def _has_condition(cond):
    "Whether cond, or a container in it, asks for anything but the family."
    return any(
        _has_condition(value) if isinstance(value, dict) else name != "family"
        for name, value in cond.items()
    )


class Check:
    "The policies of a document, the container of /policy."

    def __init__(self, policy):
        self.statements = {s["name"]: s for s in policy.get("policy-statement", [])}
        self.prefixes = {
            one["name"]: [p["ip-prefix"] for p in one.get("prefix", [])]
            for one in policy.get("prefix-list", [])
        }
        self.leaves, _ = policyplaces.refused_leaves()
        # the statements without a finding for the present binding, each with
        # the calls on the longest way down from it
        self.right = {}

    def taken(self, place, family, name, external=False):
        """Raise NotTaken where a commit refuses the policy name as the only one
        of a binding at place for the routes of family."""
        if (place, family) not in self.leaves:
            raise NotTaken(name, None, "no policy is bound at %s %s" % (place, family))
        self.right = {}
        self._statement(name, (place, family, external), ())
        if place in policyplaces.CLOSED and self._is_open(name, family):
            raise NotTaken(name, None, "The chain has an open end")

    def _statement(self, name, at, asked):
        "The calls on the longest way down from the policy name."
        if name not in self.statements:
            raise NotTaken(name, None, "The policy does not exist.")
        one = self.statements[name]
        below = 0
        for entry in one.get("entry", []):
            below = max(below, self._entry(name, entry, at, asked + (name,)))
        if "default-action" in one:
            self._default(name, one["default-action"], at)
        self.right[name] = below
        return below

    @staticmethod
    def _applies(entry, family):
        return family in entry.get("from", {}).get("family", [family])

    def _entry(self, name, entry, at, asked):
        "The calls on the way that the entry begins, 0 for one that asks nobody."
        place, family, _ = at
        if not self._applies(entry, family):
            return 0
        cond, action = entry.get("from", {}), entry.get("action", {})
        self._leaves(name, entry["name"], "from", cond, at)
        self._leaves(name, entry["name"], "action", action, at)
        reason = None
        if family == EVPN:
            reason = self._evpn(cond, action.get("evpn", {}))
        reason = (
            reason
            or self._address(action, at)
            or self._group(cond, at)
            or self._metric(action, place)
        )
        if reason:
            raise NotTaken(name, entry["name"], reason)
        if "policy" not in cond:
            return 0
        if cond["policy"] in asked:
            raise NotTaken(name, entry["name"], "a circle")
        if len(asked) > DEPTH:
            raise NotTaken(name, entry["name"], "More than 10 policies ask each other.")
        # right on another way is right here too, unless this way is too long
        below = self.right.get(cond["policy"])
        if below is None or len(asked) + below > DEPTH:
            below = self._statement(cond["policy"], at, asked)
        return below + 1

    def _default(self, name, action, at):
        self._leaves(name, None, "action", action, at)
        reason = None
        if at[1] == EVPN and action.get("evpn"):
            reason = "A default-action takes routes of every type."
        reason = reason or self._address(action, at) or self._metric(action, at[0])
        if reason:
            raise NotTaken(name, None, reason)

    def _leaves(self, name, entry, path, node, at):
        place, family, external = at
        for key, value in node.items():
            below = "%s/%s" % (path, key)
            if isinstance(value, dict):
                self._leaves(name, entry, below, value, at)
                continue
            refused = below in self.leaves[(place, family)]
            if external and place in policyplaces.SENT:
                refused = refused or below.startswith("action/local-preference/")
            if refused:
                text = "%s is refused at %s %s" % (below, place, family)
                raise NotTaken(name, entry, text, below)

    def _evpn(self, cond, change):
        types = cond.get("evpn", {}).get("route-type", [])
        gateway = change.get("gateway-ip")
        if (gateway or "rt5-mpls-label" in change) and "ip-prefix" not in types:
            return "The entry changes a field of ip-prefix routes."
        if MAC_IP_FIELDS & set(change) and "mac-ip" not in types:
            return "The entry changes a field of mac-ip routes."
        if {"l3vni", "router-mac"} & set(change):
            if not {"mac-ip", "ip-prefix"} & set(types):
                return "The entry changes a field of mac-ip and ip-prefix routes."
        if gateway and not self._one_family(cond, _is_ipv6(gateway)):
            return "The gateway IP is an IPv%d address and the entry can take" % (
                6 if _is_ipv6(gateway) else 4
            )
        return None

    def _one_family(self, cond, ipv6):
        "Whether cond takes prefixes of one family alone, IPv6 or IPv4."
        family = "ipv6" if ipv6 else "ipv4"
        if cond.get("evpn", {}).get("ip-family") == family:
            return True
        if family + "-prefix-length" in cond:
            return True
        prefixes = self.prefixes.get(cond.get("prefix-list"), [])
        return bool(prefixes) and all(_is_ipv6(p) == ipv6 for p in prefixes)

    @staticmethod
    def _address(action, at):
        "An address in action that no route of the binding can have."
        place, family, _ = at
        ipv6 = family.startswith("ipv6")
        for where, address, text in (
            (
                "ip-prefix-routes",
                action.get("evpn", {}).get("gateway-ip"),
                "gateway IP",
            ),
            ("install-filter", action.get("source-address"), "source address"),
        ):
            if place != where or address is None:
                continue
            if _is_ipv6(address) != ipv6:
                return "The %s is of the other family than" % text
            if place == "install-filter" and _is_no_source(address):
                return "No packet can have this source address."
        hop = action.get("next-hop", {})
        if ipv6 and "ipv4-address" in hop and "ipv6-global" not in hop:
            return "An IPv6 route cannot have the next hop that is set here."
        return None

    @staticmethod
    def _group(cond, at):
        "An address in cond that no group of the filter has, for its family."
        if at[0] != "multicast-filter":
            return None
        for leaf in ("source-address", "group-address"):
            address = cond.get("multicast", {}).get(leaf)
            if address and _is_ipv6(address) != at[1].startswith("ipv6"):
                return "The groups of this filter are"
        return None

    @staticmethod
    def _metric(action, place):
        "A metric in action that an IGP cannot advertise."
        if place not in IGP:
            return None
        for leaf in ("set", "add", "subtract", "minimum", "maximum"):
            value = action.get("metric", {}).get(leaf)
            if value is None:
                continue
            if not str(value).isdigit():
                return "igp, aigp and round-trip-time are metrics of BGP."
            if int(value) > IGP[place]:
                return "The metric of an"
        return None

    def _is_open(self, name, family):
        "Whether a route can leave the policy without a decision."
        one = self.statements[name]
        for entry in one.get("entry", []):
            if not self._applies(entry, family):
                continue
            kind = entry.get("action", {}).get("type")
            if kind in DECIDES and not _has_condition(entry.get("from", {})):
                return False
            if kind == "next-policy":
                return True
        return one.get("default-action", {}).get("type") not in DECIDES
