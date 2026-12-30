# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnRt2Receive(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_rt2_receive"


VALUES = ["accept-symmetric", "strip-symmetric"]
EVENTS = [
    "the routes received",
    "the routes withdrawn",
    "the next hop unreachable",
    "the next hop reachable",
    "the L3VNI deleted",
    "the L3VNI added",
    "strip-symmetric",
    "accept-symmetric",
    "another import route target",
    "the import route target back",
    "a Router's MAC local",
    "the Router's MAC not local",
    "the routes' site of origin",
    "another site of origin",
    "no site of origin",
]
POLICY = [
    "strip-symmetric",
    "accept-symmetric",
    "another import route target",
    "the import route target back",
]

HOSTS = [
    "a host of this node",
    "a host of a peer",
    "a host of this node and a peer",
    "a host of two peers, one by proxy",
    "a host of three peers, two by proxy",
]
STATES = [
    "not local",
    "its port up",
    "its port down",
    "in LACP bypass",
    "in LACP bypass with its port down",
]
CHANGES = [(at, to) for at in STATES for to in STATES if at != to]

# The checks in the order the program prints them.
CHECKS = ["%s: %s, then every event" % (v, e) for v in VALUES for e in EVENTS]
CHECKS += [
    "%s, in one hold: %s, then %s" % (v, first, second)
    for v in VALUES
    for first in POLICY
    for second in POLICY
]
CHECKS += ["%s: there and back before the copies are reaped" % v for v in VALUES]
CHECKS += [
    "strip-symmetric before the L3VNI is added",
    "accept-symmetric after it",
    "another L3VNI in the place of RED's: no copy by the old route target",
    "and none of a new UPDATE",
    "the first L3VNI back in its place",
]
CHECKS += [
    "%s%s: %s%s" % (v, held, other, after)
    for v, other in (VALUES, VALUES[::-1])
    for held in ("", ", in one hold")
    for after in (
        " imports no route for the VPN table",
        ", then the route withdrawn",
    )
]
CHECKS += [
    "the copies of one host under a summary: strip-symmetric takes all",
    "a segment before zebra's first word has no group",
    "nor behind a word without numbers",
    "it gets two of the first numbers zebra names",
    "it keeps them when zebra names others",
    "the next segment gets others, not those just given back",
    "a segment has two numbers or none",
    "a host that moved to a local segment",
    "a host that moved to a local segment: strip-symmetric",
    "accept-symmetric while it is there",
    "the host off the segment",
    "off the segment under strip-symmetric",
    "a host on a local segment, in one hold: strip-symmetric alone",
    "a host on a local segment, in one hold: "
    "strip-symmetric, then another import route target",
    "a host on a local segment, in one hold: "
    "another import route target, then strip-symmetric",
    "a host on a local segment, in one hold: accept-symmetric, then strip-symmetric",
    "the hosts withdrawn",
    "the bridge domain of a local segment gone: the tenant does not refer to it",
    "the bridge domain of a local segment gone: no copy of its hosts",
    "the bridge domain and its segment back: one reference of the tenant",
    "the bridge domain and its segment back: no copy of its hosts",
    "a segment local since its hosts were unreachable",
    "a segment not local since its hosts were unreachable",
    "a segment local since its hosts were received unreachable",
    "a segment local since its hosts were left out by the site of origin",
    "a segment local since its hosts were stored",
    "a segment without an EVI in LACP bypass",
    "a segment without an EVI in LACP bypass: no copy is withdrawn on the way",
    "the end of LACP bypass of a segment without an EVI",
    "the end of LACP bypass of a segment without an EVI: "
    "each copy is withdrawn once",
    "LACP bypass again of a segment without an EVI",
    "the end of a local segment without an EVI",
    "a segment with an EVI in LACP bypass",
    "a segment with an EVI in LACP bypass: no copy is withdrawn on the way",
    "the end of LACP bypass of a segment with an EVI",
    "the end of LACP bypass of a segment with an EVI: " "each copy is withdrawn once",
    "LACP bypass again of a segment with an EVI",
    "the end of a local segment with an EVI",
    "a segment that becomes local without an EVI",
    "a segment that ended in LACP bypass is local again without it",
    "a segment becomes local: the path of the host itself is selected",
    "the segment ends: the preferred path is selected",
    "a segment local since the site of origin left the paths out: the selection",
    "paths the site of origin left out from the start: each is imported once",
    "paths the site of origin left out from the start: the selection",
    "a host that moved away, its site is let in again: the path is imported once",
]
CHECKS += [
    "%s: the segment %s, then %s%s" % (host, at, to, more)
    for host in HOSTS
    for at, to in CHANGES
    for more in ("", ", then every state")
]
CHECKS += ["%s: two changes before zebra is told" % host for host in HOSTS]
CHECKS += ["no host of a changing segment is told as one behind this node"]
CHECKS += [
    "the attribute of a received path: the segment %s, then %s" % (at, to)
    for at, to in CHANGES
]
CHECKS += [
    "%s, the segment %s: %s" % (setting, state, what)
    for setting in ("with groups", "without groups")
    for state in ("not local", "in LACP bypass")
    for what in (
        "the age of a host route as the group comes",
        "the entry of the Router's MAC",
        "the age of a host route as the group goes",
    )
]
CHECKS += ["an IP prefix route with a segment asks for no group"]
for state, left in (("not local", "by next hop"), ("in LACP bypass", "no route")):
    for kind in ("A-D per segment", "A-D per EVI"):
        CHECKS += [
            "the segment %s, the last %s goes: no route" % (state, kind),
            "the segment %s, both kinds of A-D routes go, %s first: %s"
            % (state, kind, left),
        ]
    CHECKS += ["the segment %s: the setting changes under a host route" % state]
CHECKS += [
    "a group without a number: the host by next hop",
    "the group gets its number: the host by the group",
    "a segment becomes local behind an unreachable host: the next host is told",
    "a host of this node and a peer: the peer withdraws it",
    "a host of this node and a peer: the peer has it again",
    "a peer has a host of this node too: this node's route has nothing of the peer",
    "a peer has a host of this node too: this node's route is the same",
    "a peer has a host of this node too: this node's route is not sent again",
    "a better route of another segment: zebra keeps the word of the peer on this one",
    "a neighbor that restarts: its word of a host stays",
    "a neighbor that is down: it has no word of a host",
    "a neighbor that went down before zebra heard its word: zebra hears none",
    "a segment that ends, its last host is beaten",
    "a segment that ends with its last host",
    "three paths of a host in a circle, by proxy, its own and elsewhere",
    "three paths of a host in a circle, of this node, of a peer and elsewhere",
    "a MAC address of this node: the segment not local, then every state",
    "a MAC address of this node: the segment its port up, then every state",
    "a MAC address of this node: the segment its port down, then every state",
    "a MAC address of this node: the segment in LACP bypass, then every state",
    "a MAC address of this node: the segment in LACP bypass with its port down, then every state",
    "a host that a better path beats: the segment not local, then its port up",
    "the host behind one that is beaten: the segment not local, then its port up",
    "a host that a better path beats: the segment in LACP bypass, then its port up",
    "the host behind one that is beaten: the segment in LACP bypass, then its port up",
    "a host that a better path beats: the segment in LACP bypass with its port down, then its port up",
    "the host behind one that is beaten: the segment in LACP bypass with its port down, then its port up",
    "a host that a better path beats: the segment in LACP bypass, then its port down",
    "the host behind one that is beaten: the segment in LACP bypass, then its port down",
    "a segment of a host that is beaten when the one before it is swept",
    "a segment that ends when zebra takes its beaten host back",
    "committed: another import route target and strip-symmetric",
    "committed: the import route target back and accept-symmetric",
    "committed: another import route target and accept-symmetric",
    "committed: the import route target back and strip-symmetric",
    "committed: another import route target and accept-symmetric after strip",
    "committed: the import route target back alone",
    "committed: strip-symmetric at the node",
    "committed: accept-symmetric of the IP-VRF over it",
    "committed: strip-symmetric of the IP-VRF",
    "committed: the IP-VRF of a stripping tenant removed",
    "committed: the IP-VRF back without a value",
]
CHECKS += [
    "a segment of other nodes: zebra has the nodes with both A-D routes",
    "a segment of other nodes: the mode stays, no message but for one that comes or goes",
    "a segment of other nodes: one message for each at most",
    "a segment of other nodes: each is told as single-active while one says so",
    "the lowest bit of an ESI Label community says the mode",
    "the bridge domain gone: no member is left",
    "the bridge domain back: its members are, from the routes that stayed",
    "the bridge domain back: the mode is",
    "bgpd ends with a segment that has its nodes: nothing of it is left",
    "groups on: a tenant's hosts go where the nodes say",
    "groups on: no route names a group zebra does not have",
    "groups on: a host keeps its route while the group gets another member",
    "groups off: a tenant's hosts go where the nodes say",
    "groups off: no route names a group zebra does not have",
    "groups off: a host keeps its route while the group gets another member",
]
CHECKS += [
    "groups %s: %s" % (groups, what)
    for groups in ("on", "off")
    for what in (
        "a host goes to both nodes of its segment",
        "a node has left the segment, no host goes there",
        "no node has the segment, its hosts have no route",
        "a node is back on the segment, its hosts go there",
    )
]
CHECKS += [
    "single-active: the setting for the groups goes on and off",
    "single-active: no group is left when it is off",
    "single-active: no number for a group, each host by next hop",
    "single-active: the numbers come, each host by its group",
    "single-active: numbers for one forwarder, the hosts of the others by next hop",
    "single-active: a forwarder ends and another one gets its numbers",
    "single-active: each forwarder has its turn",
    "single-active: a group is there before a host that got it names it",
    "all-active: no number is free, or one: the hosts by next hop",
    "all-active: two numbers, for the segment: the hosts by its group",
    "all-active: all numbers are free, each host by the group",
    "single-active: no number is free, or one: the hosts by next hop",
    "single-active: two numbers, for the segment: the hosts by next hop",
    "single-active: all numbers are free, each host by its group",
    "single-active: the bridge domain gone, each host by its reporter's next hop",
    "single-active: the bridge domain back, each host by its group",
    "single-active: the hosts go",
    "single-active: no group outlives the segment in the tenant",
]
CHECKS += [
    "an own endpoint goes with %s, a route %s: %s" % (last, when, how)
    for when in ("that came meanwhile", "from before it")
    for last in ("the L3VNI", "the bridge domain")
    for how in ("asked for", "read again")
]
CHECKS += [
    "an own endpoint goes that no route was dropped for: nothing is asked",
    "an own endpoint ends with the bridge domain: its routes are asked for",
    "an own endpoint ends with the L3VNI: its routes are asked for",
]
CHECKS += [
    "in one UPDATE behind %s%s" % (first, between)
    for first in (
        "a host on a local segment",
        "a host on another segment",
        "a host on no segment",
        "an IP prefix route",
        "an IP prefix route with a segment as overlay index",
        "an EAD per EVI route",
        "an IMET route",
        "an Ethernet segment route",
    )
    for between in ("", " and an ignored route")
]
for what, sources in (
    (
        "BLUE imports from RED",
        (
            "an IPv4 prefix",
            "an IPv6 prefix",
            "an IPv4 prefix with a gateway",
            "an IPv4 prefix with a segment",
            "an IPv6 prefix with a segment",
            "an IPv6 prefix with a gateway",
            "a host on a segment",
        ),
    ),
    (
        "BLUE has gateway-ip",
        ("an IPv4 prefix", "an IPv4 prefix with a gateway"),
    ),
):
    for source in sources:
        if source.endswith("prefix with a segment"):
            CHECKS += [
                "%s: %s, BLUE has none" % (what, source),
                "%s: %s, the received route keeps its own" % (what, source),
            ]
            continue
        CHECKS += [
            "%s: %s, BLUE advertises it" % (what, source),
            "%s: %s, BLUE's route has its own overlay index" % (what, source),
            "%s: %s, BLUE's route has no segment" % (what, source),
        ]
        if source != "a host on a segment":
            CHECKS.append("%s: %s, the received route keeps its own" % (what, source))
CHECKS += [
    "the routes of both tenants name no SVI",
    "the SVI has its number: zebra is told nothing",
    "the SVI has another number: the routes of its tenant stay",
    "the SVI has another number: the routes imported direct stay",
    "the SVI has another number: the routes imported through the VRF device stay",
    "three bridge domains have the hosts: all to the primary of RED's lowest VNI",
    "bd100 lets the hosts go: all to the primary of bd200",
    "only BLUE's bridge domain has the hosts: each to its reporter",
    "bd100 has the hosts again: all to its primary",
    "bd100 is BLUE's now: all to the primary of bd200",
    "bd100 is RED's again: all to its primary",
    "the SVI of bd100 leaves RED: all to the primary of bd200",
    "the SVI of bd100 is in RED again: all to its primary",
    "withdrawn from bd100, its selection waits: all to the primary of bd200",
    "bd100 has the hosts again, its selection waits: all to its primary",
    "the A-D routes of bd100 have a second route target: all to its primary",
    "bd100 lets the hosts go, its selection waits: all to the primary of bd200",
    "bd100 takes the hosts back, its selection waits: all to its primary",
    "the selection of bd100 goes on: all to its primary",
    "the last A-D route of bd100 goes: each host to its reporter",
    "the A-D routes of bd100 are back with a primary: all hosts to it",
    "a segment ends, zebra is slow: no message behind one that waits",
    "a segment is back at once without a primary: each host to its reporter",
    "a segment is back at once and gets another primary: all hosts to it",
    "a segment ends, zebra takes all: no message behind one that waits",
    "a segment is back later without a primary: each host to its reporter",
    "a segment is back later and gets another primary: all hosts to it",
    "ead-evi-receive on: V is out in bd100, its hosts to the backup",
    "ead-evi-receive off: V says nothing and keeps its hosts",
    "ead-evi-receive is on again: V is out in bd100, its hosts to the backup",
    "ead-evi-receive is off again: V says nothing and keeps its hosts",
    "a word that is not told yet: zebra's word of the table waits",
    "it is told: nothing waits any more",
    "zebra asks for bd100: its word once, in front of the hosts",
    "bd200 ends: zebra hears the end of its word",
    "bd200 is back: zebra has its word again",
    "the segment is gone: zebra has no word of it",
]
CHECKS += ["the EVPN instance ends with a segment, its group and its hosts"]
for check in CHECKS:
    TestBgpEvpnRt2Receive.okfail(check)
