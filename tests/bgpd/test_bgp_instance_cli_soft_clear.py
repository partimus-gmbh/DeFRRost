# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cli_soft_clear.c adds to the program, in the
# order the program prints them.
class TestBgpInstanceCliSoftClear(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"


STARTS = ["all clear", "all set"]

# Every command runs in the default instance and in the one of a VRF.
INSTANCES = ["", ", vrf RED"]

COMMANDS = [
    "bgp cluster-id 10.0.0.9",
    "bgp cluster-id 10.0.0.10",
    "bgp cluster-id 1",
    "bgp cluster-id 4294967295",
    "bgp cluster-id 0.0.0.0",
    "no bgp cluster-id",
    "no bgp cluster-id 10.0.0.10",
    "bgp client-to-client reflection",
    "no bgp client-to-client reflection",
    "bgp default local-preference 200",
    "bgp default local-preference 300",
    "bgp default local-preference 0",
    "bgp default local-preference 4294967295",
    "bgp default local-preference 100",
    "no bgp default local-preference",
    "no bgp default local-preference 300",
    "bgp disable-ebgp-connected-route-check",
    "no bgp disable-ebgp-connected-route-check",
]

# One command that clears inbound and one that clears outbound.
DIRECTIONS = ["bgp default local-preference 300", "bgp cluster-id 10.0.0.10"]

ANSWERS = [
    "the clear of a peer cannot clear inbound",
    "the clear of a peer has no such address family",
]

ZEBRA = [
    "zebra was told that BGP restarts gracefully",
    "a peer restarts gracefully",
]

for instance in INSTANCES:
    for command in COMMANDS:
        for start in STARTS:
            TestBgpInstanceCliSoftClear.okfail("%s%s, %s" % (command, instance, start))

# Every command once more while the clear of a peer fails.
for answer in ANSWERS:
    for command in COMMANDS:
        for start in STARTS:
            TestBgpInstanceCliSoftClear.okfail("%s, %s, %s" % (command, answer, start))

# The same with the messages to zebra behind each text.
for answer in ANSWERS:
    for command in COMMANDS:
        for start in STARTS:
            TestBgpInstanceCliSoftClear.okfail(
                "%s, %s, %s, %s" % (command, answer, start, ZEBRA[0])
            )

# Numbers that the parser takes and the command refuses.
for start in STARTS:
    for command in ["bgp cluster-id +1", "bgp cluster-id 08"]:
        TestBgpInstanceCliSoftClear.okfail("%s, %s" % (command, start))

TestBgpInstanceCliSoftClear.okfail(
    "bgp cluster-id 10.0.0.10, the first peer is internal, all clear"
)
TestBgpInstanceCliSoftClear.okfail(
    "no bgp cluster-id, the first peer is internal, all set"
)

for command in DIRECTIONS:
    for zebra in ZEBRA:
        TestBgpInstanceCliSoftClear.okfail("%s, %s" % (command, zebra))
