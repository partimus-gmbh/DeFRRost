# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnEsElect(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_es_elect"


# The cases in the order the program prints them.
for case in [
    "the route by default",
    "the route by the entry and not by zebra",
    "the route by the algorithm",
    "no route without an entry",
    "the entry comes after the segment",
    "the entries of several segments",
    "ranges are taken and not said",
    "ranges are refused",
    "a policy takes the community out",
    "two communities say what none does",
    "the members are shown",
    "what keeps our route in",
    "nothing differs",
    "a bit differs",
    "a bit without a name differs",
    "the algorithm differs",
    "an algorithm nobody knows",
    "a difference is told once",
    "a difference changes and ends",
    "a difference ends with the node",
    "a difference ends by our commit",
    "a difference is in the list",
    "the EVIs of a segment alone",
    "the EVIs by preference",
    "the EVIs by do not preempt",
    "the EVIs by modulo",
    "the EVIs in a range",
    "the EVIs without a number",
    "the EVIs by their VLAN",
    "a preference without effect is shown as one",
    "zebra is told behind the wait",
    "zebra is told at once that another node forwards",
    "zebra is told when a word is another one",
    "zebra is told for the life it named",
    "each EVI has a wait of its own",
    "the beginning ends without an EVI that waits",
    "the route says that A-D routes count",
    "a node counts with both its A-D routes",
    "A-D routes count when one node says so",
    "our own A-D routes count too",
    "an A-D route is about one EVI",
    "an A-D route costs a look at one EVI",
    "an EVI is not forgotten for the route of another",
    "an EVI waits for its import",
    "a node counts until its routes can be seen",
    "zebra is told in two messages",
    "zebra is told into the socket's buffer",
    "the connection breaks between two EVIs",
    "a new zebra is told what it names",
    "an EVI goes before its word",
    "the end of bgpd takes nothing back",
    "a new bgpd says the words of the one before",
    "a node that is alone says so",
    "a kept word stands until another node is known",
    "the wait begins when updates may leave",
    "an EVI without its bridge domain is not told",
    "what zebra was told and what is waited for are shown",
]:
    TestBgpEvpnEsElect.okfail(case)
