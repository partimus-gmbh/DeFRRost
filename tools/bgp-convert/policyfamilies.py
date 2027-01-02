# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The clauses of a route-map that ask for the family of the route, its table
or its kind before anything else, where the word of /policy does not.

For each clause: the families in whose routes both say the same, and those
in whose routes the clause of today is never true, or does nothing. Any
other family is refused. A clause that is not here says the same as its new
word in every family that the place takes.
"""

UNICAST4 = ("ipv4-unicast", "ipv4-multicast")
UNICAST6 = ("ipv6-unicast", "ipv6-multicast")
PLAIN4 = UNICAST4 + ("ipv4-labeled-unicast",)
PLAIN6 = UNICAST6 + ("ipv6-labeled-unicast",)
VPN = ("ipv4-vpn", "ipv6-vpn")
EVPN = ("l2vpn-evpn",)
FLOWSPEC = ("ipv4-flowspec", "ipv6-flowspec")
UNREACHABILITY = ("ipv4-unreachability", "ipv6-unreachability")
IPV4 = PLAIN4 + VPN[:1] + UNREACHABILITY[:1]
IPV6 = PLAIN6 + VPN[1:] + UNREACHABILITY[1:]
# an entry names one of these where the route-map is bound in it, and else not
SELDOM = FLOWSPEC + UNREACHABILITY

ALIKE = "alike"
NEVER = "never"

# A VPN route has its next hop in other fields, with a link-local one that
# the clause of today passes over.
_NEXT_HOP4 = (PLAIN4, IPV6 + EVPN)
_NEXT_HOP6 = (PLAIN6, IPV4 + EVPN)
_BLACKHOLE4 = (PLAIN4, IPV6)
_BLACKHOLE6 = (PLAIN6, IPV4)

BGP_CONDITIONS = {
    # an access list does not see the address inside of an EVPN route
    "ipv4-address-list": (IPV4 + IPV6, EVPN),
    "ipv6-address-list": (IPV4 + IPV6, EVPN),
    "ipv4-next-hop-list": _NEXT_HOP4,
    "ipv4-next-hop-prefix-list": _NEXT_HOP4,
    "ipv6-next-hop-list": _NEXT_HOP6,
    "ipv6-next-hop-prefix-list": _NEXT_HOP6,
    "ipv4-next-hop-type": _BLACKHOLE4,
    "ipv6-next-hop-type": _BLACKHOLE6,
    # an IPv6 route can have a mapped IPv4 next hop
    "ipv4-nexthop": (PLAIN4 + EVPN, IPV6),
    "ipv6-nexthop": (PLAIN4 + PLAIN6 + EVPN, ()),
    # the family of the route is asked, and not that of the session alone
    "ip-route-source": (IPV4, IPV6 + EVPN),
    "ip-route-source-prefix-list": (IPV4, IPV6 + EVPN),
    "match-vpn-dataplane": (VPN + EVPN, ("ipv4-unicast", "ipv6-unicast")),
}

# These ask for the table that has the path. All others ask for the family of
# the route, by which a policy is asked too.
OF_THE_TABLE = ("match-vpn-dataplane",)
# what an instance imports is the path of the VPN table, for a unicast route
FROM_VPN = ("vpn-leaking-import",)

# The next hop of a route in zebra has a family of its own.
ZEBRA_CONDITIONS = {
    "ipv4-next-hop-list": (UNICAST4, ()),
    "ipv4-next-hop-prefix-list": (UNICAST4, ()),
    "ipv4-next-hop-type": (UNICAST4, UNICAST6),
    "ipv6-next-hop-type": (UNICAST6, UNICAST4),
}

# With a label or a VNI beside it a next hop means more: refused. That of a
# flowspec rule is where an import redirects its packets to.
BGP_ACTIONS = {
    "ipv4-next-hop": (UNICAST4 + FLOWSPEC[:1], IPV6 + FLOWSPEC[1:]),
    "set-ipv4-nexthop": (UNICAST4 + FLOWSPEC[:1], IPV6 + FLOWSPEC[1:]),
    "ipv6-nexthop-global": (UNICAST6 + FLOWSPEC, ()),
    "ipv6-next-hop": (UNICAST6 + FLOWSPEC, ()),
    "ipv6-peer-address": (UNICAST6 + FLOWSPEC, ()),
    "ipv6-prefer-global": (UNICAST6 + FLOWSPEC, ()),
    "ipv4-vpn-address": (UNICAST4, ()),
    "ipv6-vpn-address": (UNICAST6, ()),
}

CONDITIONS = {"BGP": BGP_CONDITIONS, "ZEBRA": ZEBRA_CONDITIONS}


def answer(table, clause, family):
    """ALIKE, NEVER, or None where neither holds for the routes of
    family."""
    if clause not in table:
        return ALIKE
    alike, never = table[clause]
    if family in alike:
        return ALIKE
    return NEVER if family in never else None
