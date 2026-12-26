# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import itertools

import frrtest


class TestZebraEvpnNeighWire(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_neigh_wire"


STATES = [
    "reachable",
    "noarp",
    "permanent",
    "stale",
    "before a probe",
    "in its probe",
]


def states_of_a_host(family, node, synchronized):
    "Each state behind each other one. A synchronized row is never permanent."
    left_out = ("noarp", "permanent") if synchronized else ()
    for before in STATES + ["without a row"]:
        for now in STATES:
            if before in left_out or now in left_out:
                continue
            TestZebraEvpnNeighWire.okfail(
                "%s, %s%s, %s behind %s"
                % (
                    family,
                    node,
                    ", a synchronized row" if synchronized else "",
                    now,
                    before,
                )
            )


for family in ("IPv4", "IPv6"):
    states_of_a_host(family, "a MAC without a port", False)
    states_of_a_host(family, "a port beside the segment", False)
    states_of_a_host(family, "a port of the segment", False)
    TestZebraEvpnNeighWire.okfail("%s, the probe is for another MAC" % family)
    states_of_a_host(family, "a port of the segment", True)
    for case in [
        "a host of the segment",
        "its row is told as zebra wrote it",
        "the host answers here too",
        "and has not for a while",
    ]:
        TestZebraEvpnNeighWire.okfail("%s, %s" % (family, case))
    for state in ("stale", "before its probe", "in its probe"):
        for case in [
            "the address is a remote host's, the old row is told",
            "the host is remote now, its old row is told",
            "another host of the segment has it, the old row is told",
        ]:
            TestZebraEvpnNeighWire.okfail("%s, %s %s" % (family, case, state))
    for case in [
        "the kernel's timer keeps the old row",
        "the kernel asks the old one",
        "a host here answers for it",
    ]:
        TestZebraEvpnNeighWire.okfail(
            "%s, the address is a remote host's, %s" % (family, case)
        )

for family in ("IPv4", "IPv6"):
    for case in [
        "a host of the kernel's own",
        "a peer of the segment has it",
        "it moves to another node",
        "somebody deletes the row",
        "it is frozen",
        "it is let go",
        "a host here has the address",
        "the host's row is the kernel's",
        "a peer has it by proxy, another host is a router",
        "it is no router any more",
        "a peer has the host too, which is a router by now",
        "a peer has a host of this node by proxy",
        "the peer lets go",
        "three hosts of this node",
        "a peer has one for a moment",
        "it speaks here again",
        "the next one speaks at once",
        "a peer has the last one's address for a moment",
        "a host's address is held",
        "a peer has the address that is held",
        "the peer's address is let go",
        "a peer has it for a moment while it is held",
        "two hosts of another node",
        "the route of one ends",
        "a gateway set takes the address of the other one",
        "the show, the kernel has not answered",
        "the show, a host of another node",
        "the show, it is frozen",
        "the show, the kernel refuses it",
        "the show, a host here",
        "the show, a row from before the start",
        "the show, the VNI has no VLAN",
        "no look through all instances, a host",
        "no look through all instances, a next hop",
        "no look through all instances, an SVI of no instance",
        "rows from before the start",
        "a stop before the start is over",
        "three VLANs",
        "the bridge ends to filter",
        "the bridge begins to filter",
        "the VNI gets another VLAN",
        "another VNI gets the VLAN it had",
        "a peer has two hosts",
        "nobody knows of them any more",
        "the kernel asks the one that is there",
        "the kernel asks the one that is away",
        "the one that is away has no row",
        "the one that answers is a host of the other VNI",
        "the one that is away is not",
        "a host's address becomes a next hop",
        "the next hop goes, the host stays",
        "a next hop's address becomes a host's",
        "the host goes, the next hop stays",
        "a host is heard on a shared SVI",
        "a next hop's address on an SVI of another VLAN",
        "a bridge domain behind its tenant in a VLAN",
        "a host says a gateway's MAC",
        "it says its own",
        "a host of another node",
        "it moves here",
        "the show, a host that has moved here",
        "it moves back",
        "a host that is heard, a next hop",
        "the kernel asks a remote host",
        "nothing is written for that",
        "another node's host says that it has the address",
        "the row is as before",
        "a host here says it",
        "the row is the kernel's",
        "it answers the kernel",
        "its number is above the route's",
        "it does not answer, the route has the address again",
        "so does its row",
        "the route ends",
        "nothing is left",
        *(
            "a host here, a peer's static route: " + form
            for form in (
                "the MAC and the address, written",
                "the MAC and the address, at once",
                "the address alone, at once",
                "the address alone, and static no longer, at once",
            )
        ),
        "the table is read while the kernel asks",
        "another program changes the row while the kernel asks",
        "the route has ended, the table is read while the kernel asks",
        "the start reads a row that the kernel asks for",
        "a static MAC of a port here, a peer's route",
        "the row of its address is the kernel's",
        "the host with the static MAC answers",
        *(
            "%s, %s" % (node, case)
            for node in ("a port of the segment", "a port beside the segment")
            for case in [
                *("a claim, message %u" % i for i in range(4)),
                "the kernel is asked to probe",
                "the claim is answered",
                "a host that had answered is silent",
            ]
        ),
        "a start with many hosts, each is here",
        "a start with many hosts, none is asked",
        "a row that nobody knows, its host is there",
        "its host is there, the kernel asks it",
        "its host is there, it answers",
        "a row that nobody knows, its host has gone",
        "its host has gone, the kernel asks it",
        "its host has gone, the route has the address",
        "its host has gone, the row is the route's",
        "the peer has let go of its host",
        "a host of a peer that has let go, the kernel's timer tells of it",
        *itertools.chain.from_iterable(
            (
                "announced " + over,
                "announced %s, bgpd does not have it" % over,
                "announced %s, writes" % over,
                "announced %s, the kernel asks" % over,
                "announced %s, the row" % over,
                "announced %s, and answered" % over,
                "announced %s, and answered, bgpd has it" % over,
                "announced %s, and silent later" % over,
                "announced %s, and silent later, writes" % over,
            )
            for over in [
                "an address that nobody had",
                "over the row of another host",
                "over the row of a peer's host",
            ]
        ),
        "announced, its MAC is at no port yet, writes",
        "announced, its MAC comes to the segment",
        "announced, its MAC comes to the segment, the kernel asks",
        "announced, its MAC comes to the segment, writes",
        "two announced, nobody knows their MAC yet, writes",
        "two announced, the peer has their MAC",
        "two announced, the peer has their MAC, writes",
        "two announced, the peer has their MAC, the kernel asks",
        "announced and asked, its MAC comes to the segment",
        "announced and asked, its MAC comes to the segment, bgpd does not have it",
        "announced and asked, it answers at the segment",
        "announced and asked, it answers at the segment, bgpd has it",
        "announced, a look misses the row, writes",
        "announced, a look misses the row, the kernel asks",
        "announced, a look misses the row, tried again, writes",
        "an old row is read while the write is out",
        "announced behind an old read",
        "announced behind an old read, the kernel asks",
        "a host elsewhere",
        "the host has gone, a look misses the row",
        "the host has gone, a look misses the row, tried again",
        "announced, its row has gone unread, one look more, nothing is written",
        "announced, its row has gone unread, no third look, nothing is written",
        "announced, nobody answers",
        "announced, nobody answers, asked once more",
        "announced, nobody answers",
        "a late address, the route stays",
        "a late address, the route stays",
        "a late address, the route stays, asked once more",
        "a late address, the route stays, no answer, asked once more",
        "a late address, the route stays, no answer",
        "a late address, the route stays, no answer again, asked once more",
        "a late address, the route stays, no answer again",
        "a late address, the route stays, the host asks",
        "a late address, the route stays, the host asks, asked once more",
        "a late address, the route goes",
        "a late address, the route goes",
        "a late address, the route goes, asked once more",
        "a late address, the route goes, no answer, asked once more",
        "a late address, the route goes, no answer",
        "a late address, the route goes, no answer again, asked once more",
        "a late address, the route goes, no answer again",
        "a late address, the route goes, the host asks",
        "a late address, the route goes, the host asks, asked once more",
        "the end in front of the result, by a message, asked once more",
        "the end in front of the result, by a message",
        "the end in front of the result, by a message",
        "the end in front of the result, by a read, asked once more",
        "the end in front of the result, by a read",
        "the end in front of the result, by a read",
        "the end in front of the result, by a message and a read, asked once more",
        "the end in front of the result, by a message and a read",
        "the end in front of the result, by a message and a read",
        "the end in front of the result, by a read and a message, asked once more",
        "the end in front of the result, by a read and a message",
        "the end in front of the result, by a read and a message",
        "it has answered",
        "it has answered, and ends long after, asked once more",
        "it has answered, and ends long after",
        "many hosts that never answer, asked once more",
        "announced, a peer has heard it",
        "announced, a peer has heard it, nobody asks",
        "the word of the peer is over",
        "the word of the peer is over, nobody asks",
        "the old route comes over the claim",
        "the old route comes over the claim, the kernel asks",
        "nobody answers, the old route has the address",
        "nobody answers, the row is the route's",
        "a route with a higher number has the address",
        "many claims, a port of the segment, writes",
        "many claims, a port beside the segment, writes",
        "the MAC of a peer is local without a port",
        "a host with the MAC of a peer says it",
        "the kernel hears it again",
        "the MAC of an address is static",
        "its MAC is not static any more",
        "the address is immutable",
        "the address is not immutable any more",
        "a kernel without the mark",
        "the row keeps its MAC",
        "two hosts have a MAC",
        "a gateway set takes it",
        "the set lets go",
        "two hosts have a MAC again",
        "a gateway set lets go of it at once",
        "an SVI of both",
        "another VRF, heard behind the deletes",
        "back, heard behind the deletes",
        "another VRF, heard before the deletes",
        "back again, heard before the deletes",
        "nothing is kept of a device that has ended",
        "an SVI of both is made again",
        "a late answer for a device that ended asks for nothing",
        "the new device has the number of the old one",
        "the writes are queued",
        "that of the SVI that ended is taken back",
        "no row of a VXLAN device is",
        "no row of the bridge is",
        "a new SVI has the index, in another VLAN",
        "the row of the VXLAN device that ended is taken back",
        "the row of an SVI is not",
        "the rows of the bridge that ended are taken back",
        "a write goes on when another one follows it",
        "both writes for a row of the VXLAN device are taken back",
        "no row of the bridge is, with its port",
        "a write goes on when another one follows it",
        "all writes for rows of the bridge are taken back",
        "the filters are asked for",
        "those of the device that ended are taken back",
        "the next device with the index gets its own",
        "until it ends",
        "a write that another one follows goes on",
        "the last route has the row",
        "the old row is told before the write is sent",
        "the old row is told while it is out",
        "the old row is told behind it",
        "the kernel has the remote host",
        "an earlier zebra's row, read behind the peer's word",
        "an earlier zebra's row, told again behind the peer's word",
        "an earlier zebra's row, its host answers",
        "an earlier zebra's row, its host does not answer behind the peer's word",
        "an earlier zebra's row, told while the write is out",
        "the kernel has what the peer says",
        "the host says a new MAC",
        "the host says the MAC from before the start",
        "the host says a new MAC behind a time without an answer",
        "a step of the row with the host's MAC, behind the peer's word",
        "the host of an earlier zebra's row says a new MAC",
        "an instance ends in the start, its old rows wait",
        "the start is over, they are nobody's",
        "a remote host without an SVI is not active",
        "nor when it is held and let go",
        "it is when the SVI comes",
        "the SVI comes behind the route",
        "and stays so with a new MAC",
        "the first VNI of a VLAN has gone, a device for each",
        "a host is heard there, a device for each",
        "no look through all instances, there, a device for each",
        "a route ends there, a device for each",
        "the first VNI of a VLAN has gone, a single one",
        "a host is heard there, a single one",
        "no look through all instances, there, a single one",
        "a route ends there, a single one",
        "a next hop on a single VXLAN device",
        "the kernel refuses to delete the row",
        "the next try is taken",
        "a next hop on a single VXLAN device",
        "the route is gone, the time of the row is not over",
        "the route is gone",
        "the kernel refuses the row",
        "the next try to write it is taken",
        "its router has another MAC",
        "the row on the device goes, not by zebra",
        "somebody writes another MAC into it",
        "it is up again",
        "a next hop on a single VXLAN device",
        "an earlier zebra's row is inherited",
        "rows of a single VXLAN device for no next hop",
        "without a segment a host counts that has not answered for a while",
        "without a segment, bgpd has it",
        "the port has a segment, it learns its MACs anew, bgpd does not have it",
        "the first segment comes, it does not",
        "the first segment comes, bgpd does not have it",
        "one that answers does",
        "one that answers, bgpd has it",
        "one at another port does",
        "one at another port, bgpd has it",
        "the last segment has gone, a host has not spoken for a while",
        "the last segment has gone, bgpd has it",
        "one at another port, all the time, bgpd has it",
        "no row is read again",
        "a silent host beside the segment, bgpd has it",
        "it moves to the segment",
        "it moves to the segment, bgpd does not have it",
        "a host that answers moves with it, bgpd has it",
        "it moves back",
        "it moves back, bgpd has it",
        "the other one moves back, bgpd has it",
        "it answers at the segment, bgpd has it",
        "the kernel gives it up, and its MAC moves, bgpd does not have it",
        "a silent host, a peer of the segment has it",
        "for the peer, bgpd has it",
        "the peer speaks for it alone",
        "the host answers here",
        "it is silent again",
        "an address by the peer's word alone",
        "the peer's word has ended, and the time for it",
        "two addresses of a MAC by the peer's word, bgpd has it",
        "the second one, bgpd has it",
        "the MAC is at another port, nobody was heard there, bgpd does not have it",
        "nor the second one, bgpd does not have it",
        "it is heard, bgpd has it",
        "a peer says an address of a MAC that is at another port, bgpd does not have it",
        "the peer says another MAC, for somebody else",
        "nobody is active with it, bgpd does not have it",
        "a host that both nodes hear",
        "the port goes",
        "for the peer, the port has gone, bgpd has it",
        "it answers by the network",
        "the port is back, nobody was heard",
        "it answers at the port",
        "a host elsewhere, bgpd says it behind the peer's end",
        "a host that is held, another one elsewhere with a lower number",
        "the SVI ends, and the one here with it",
        *(
            "the MAC leaves the segment %s two words of the peer, bgpd does not have it"
            % when
            for when in ("in front of", "between", "behind")
        ),
        "a host with a permanent row",
        "its row goes",
        "the row of RFC 5549 is not written for that",
        "the row of RFC 5549 goes and is written again",
        "more rows than are out at a time",
    ]:
        TestZebraEvpnNeighWire.okfail("%s, %s" % (family, case))
    # hosts' routes, "complete", the tenant's route, the time is over
    for order in ("".join(letters) for letters in itertools.permutations("HCTO")):
        TestZebraEvpnNeighWire.okfail(
            "%s, both start again, %s, the next hop" % (family, order)
        )
        TestZebraEvpnNeighWire.okfail("%s, both start again, %s" % (family, order))

for case in [
    "the SVI of a bridge domain",
    "the SVI of another one",
    "a macvlan on the SVI",
    "the SVI of a tenant alone",
    "a bridge that filters",
    "a bridge that does not filter",
    "a VLAN device on it",
]:
    TestZebraEvpnNeighWire.okfail("a device changes, %s" % case)

for when, devices in [
    (
        "each VLAN has its VNI",
        [
            "the SVI of a bridge domain",
            "the SVI of another one",
            "a MAC-VLAN above the SVI",
            "a MAC-VLAN above nothing",
            "a second VLAN device of the VLAN",
            "the SVI of a tenant alone",
            "a VLAN without a VNI",
            "a bridge that filters",
            "a port",
        ],
    ),
    (
        "two VLANs exchange their VNIs",
        [
            "the SVI of a bridge domain",
            "the SVI of another one",
            "a MAC-VLAN above the SVI",
        ],
    ),
    (
        "the SVI is down",
        ["the SVI of a bridge domain", "a MAC-VLAN above the SVI"],
    ),
    (
        "the bridge domain has no VXLAN device",
        ["the SVI of a bridge domain", "a MAC-VLAN above the SVI"],
    ),
]:
    for device in devices:
        TestZebraEvpnNeighWire.okfail("a subnet, %s, on %s" % (when, device))
