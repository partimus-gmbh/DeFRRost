# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraTcIdent(frrtest.TestMultiOut):
    program = "./test_zebra_tc_ident"


# the checks of test_zebra_tc_ident.c, in the order it runs them
CASES = [
    "table: every filter zebra makes is found again by its key and kind, with its index",
    "table: no two filters have one key, and none has the key of a gateway drop",
    "table: no filter without a VTEP of the family, an index in range and the right hook",
    "table: another chain, preference, protocol, kind or handle is somebody else's",
    "table: a plain ingress qdisc holds the rows of both hooks, each told with its own",
    "requests: each names the chain and the kind, and no key with a 0",
    "requests: a buffer that is too small gives no message, whatever its size",
    "answers: what zebra writes reads back as right",
    "answers: a VLAN match reads back with its ID",
    "answers: a filter for what is not flooded is another one",
    "answers: any change of one field is another content",
    "answers: the recorded filters of a clsact are all told, zebra's as right",
    "answers: a filter for the egress on a plain ingress qdisc is told as the egress row",
    "answers: a plain ingress qdisc and a shared block are told from a clsact",
    "answers: an attribute nobody knows leaves a filter right as far as known",
    "answers: a message cut anywhere is an error or not zebra's content",
    "answers: another device, hook or type of message is an error",
    "answers: the drop of one unicast MAC is a gateway drop, of a group MAC not",
    "answers: the frames an action counted, also more than 32 bits hold",
    "marks: a mask of the whole byte, of a part of it and of none",
    "marks: what cannot be read, two writes and a program are told as unreadable",
    "marks: the one action that writes the mark is told beside others",
    "marks: a mark that two actions write is told as that of neither",
    "heads: one before its filters is none, one alone is somebody else's filter",
    "others: the first 16 are told, the rest counted with those that can mark",
    "heads: one of another protocol or kind is none of the filter's",
    "vlans: every accept is found again by its key and kind, with its VLAN ID",
    "vlans: no accept without a VLAN ID in range and the right hook",
    "vlans: what zebra writes reads back as right, in the set of its place",
    "vlans: an accept with another content is told apart, also when it is told twice",
    "clients: an add is refused in the ranges, a delete where it can name a row",
]

for case in CASES:
    TestZebraTcIdent.okfail(case)
