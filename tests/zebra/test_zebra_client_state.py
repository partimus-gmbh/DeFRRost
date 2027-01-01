# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraClientState(frrtest.TestMultiOut):
    program = "./test_zebra_client_state"


KINDS = [
    "VRF label",
    "MPLS entry",
    "label on a route",
    "table range",
    "label range",
    "SR policy",
    "PBR rule",
    "PBR set",
    "PBR set entry",
    "PBR iptable",
    "opaque registration",
    "SRv6 locator chunk",
    "pseudowire",
    "tc qdisc",
    "tc class",
    "tc filter",
]

# what the kernel has nothing of, or what another program looks at
NOT_IN_KERNEL = [
    "table range",
    "label range",
    "opaque registration",
    "SRv6 locator chunk",
    "pseudowire",
]

CASES = [
    "it goes with its session",
    "the end of the first instance leaves the second",
    "the end of the second instance leaves the first",
    "a late end leaves what the next session said",
]

for kind in KINDS:
    for case in CASES:
        TestZebraClientState.okfail(kind + ", " + case)
for kind in KINDS:
    if kind not in NOT_IN_KERNEL:
        TestZebraClientState.okfail(
            kind + ", each path of a restart ends with what the kernel should have"
        )
for case in [
    "it goes in front of the answers about its entries",
    "the next session has it anew behind that",
    "nothing is left in the kernel",
]:
    TestZebraClientState.okfail("PBR set, " + case)
TestZebraClientState.okfail(
    "label on a route, each word of two daemons on it, in each state"
)
TestZebraClientState.okfail(
    "label on a route, the same with one gateway, alone and with a device"
)
TestZebraClientState.okfail(
    "tc, the answer to a session that ended goes to no other one"
)
for case in [
    "a message for one that ended does not go to the next one",
    "the message goes to the session that it names",
    "who is told of a receiver sends to that one alone",
    "a late end is no end of the receiver",
    "the end of the last one is told",
    "who asks is told once of each session that receives, whenever the old ones end",
    "a receiver in the name of another, each order of three",
    "one that asks in the name of another, each order of three",
    "the next session takes back what the one before said",
    "a turn has an end inside of what one client sent",
]:
    TestZebraClientState.okfail("opaque registration, " + case)
for case in [
    "it stays when the client is complete",
    "a graceful restart keeps it",
    "the end of it for one family is not the end of it",
    "the end of the restart takes what was not asked again",
    "it goes with its session",
]:
    TestZebraClientState.okfail("router advertisement, " + case)
for case in [
    "the next session gets the same one in front of the late end",
    "and the late end takes nothing of it",
]:
    TestZebraClientState.okfail("label range, " + case)
for kind in ["label range", "table range"]:
    TestZebraClientState.okfail(
        kind + ", an earlier session does not give back what the next one has"
    )
TestZebraClientState.okfail("PBR set, its entries go with it, whoever said them")
for case in [
    "the late end leaves the label that another VRF has now",
    "the late end leaves the label that another family has still",
    "both go with the next session",
]:
    TestZebraClientState.okfail("VRF label, " + case)
for case in [
    "the same number with another type moves the entry",
    "of two families with two types each ends its own entry",
]:
    TestZebraClientState.okfail("VRF label, " + case)
TestZebraClientState.okfail(
    "MPLS entry, one with a backup next hop alone goes with its session"
)
TestZebraClientState.okfail(
    "label on a route, it goes when the next hop got its device behind it"
)
for case in [
    "the first one changes it",
    "the same one again does not change it",
    "another one takes the place of it",
    "the same one from the next session is that one's",
    "and goes with it",
]:
    TestZebraClientState.okfail("label on a route, " + case)
for case in [
    "the older one that lives on is warned of",
    "one that has ended is not",
]:
    TestZebraClientState.okfail("two daemons, " + case)
