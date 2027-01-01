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
    "tc qdisc",
    "tc class",
    "tc filter",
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
TestZebraClientState.okfail(
    "label on a route, each word of two daemons on it, in each state"
)
TestZebraClientState.okfail(
    "tc, the answer to a session that ended goes to no other one"
)
for case in [
    "it stays when the client is complete",
    "a graceful restart keeps it",
    "the end of the restart takes what was not asked again",
    "it goes with its session",
]:
    TestZebraClientState.okfail("router advertisement, " + case)
for case in [
    "the next session gets the same one in front of the late end",
    "and the late end takes nothing of it",
]:
    TestZebraClientState.okfail("label range, " + case)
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
for case in [
    "the older one that lives on is warned of",
    "one that has ended is not",
]:
    TestZebraClientState.okfail("two daemons, " + case)
