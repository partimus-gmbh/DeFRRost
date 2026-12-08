# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cli_process.c adds to the program, in the
# order the program prints them.
class TestBgpInstanceCliProcess(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"


STARTS = ["all clear", "all set"]

LOCAL_MAC = [
    "bgp local-mac vni 100 mac 00:11:22:33:44:55 seq 0",
    "bgp local-mac vni 1 mac 00:aa:bb:cc:dd:ee seq 7",
    "bgp local-mac vni 16777215 mac 00:11:22:33:44:55 seq 4294967295",
    "no bgp local-mac vni 100 mac 00:11:22:33:44:55",
    "no bgp local-mac vni 1 mac 00:aa:bb:cc:dd:ee",
    "no bgp local-mac vni 16777215 mac 00:11:22:33:44:55",
]

# A command that is refused without a call, and the default instance then.
LOCAL_MAC_REFUSED = [
    ("bgp local-mac vni 100 mac zz seq 0", "there"),
    ("bgp local-mac vni 100 mac 00:11:22:33:44 seq 0", "there"),
    ("no bgp local-mac vni 100 mac zz", "there"),
    ("bgp local-mac vni 100 mac 00:11:22:33:44:55 seq 0", "hidden"),
    ("no bgp local-mac vni 100 mac 00:11:22:33:44:55", "hidden"),
    ("bgp local-mac vni 100 mac zz seq 0", "hidden"),
    ("no bgp local-mac vni 100 mac zz", "hidden"),
]

ALIAS = [
    "a pair and its refusals",
    "a large community and a name",
    "an alias left behind is deleted before the warning",
    "nothing left behind and the same warning",
    "the alias of the other community removed",
    "a longer community behind a shorter one",
]

# What the delay of an instance was like before its removal.
WAYS = [
    started + more
    for more in [
        "",
        ", update delay",
        ", zebra holds",
        ", update delay, zebra holds",
    ]
    for started in ["not started", "started", "over", "started and over"]
]

# The two instances in ways that differ: the default one, the one of the VRF.
MIXED = [(1, 0), (0, 1), (1, 5), (9, 1), (2, 1)]

NO_DELAY = "no bgp advertisement-delay"

INTERFACE = [
    "mpls bgp forwarding",
    "no mpls bgp forwarding",
    "mpls bgp l3vpn-multi-domain-switching",
    "no mpls bgp l3vpn-multi-domain-switching",
]

LINKS = ["down", "up"]

TestBgpInstanceCliProcess.okfail("the instances of the process, as the frame made them")

for command in LOCAL_MAC:
    for start in STARTS:
        for answer in ["succeeds", "fails"]:
            TestBgpInstanceCliProcess.okfail(
                "%s, the call %s, %s" % (command, answer, start)
            )

for command, instance in LOCAL_MAC_REFUSED:
    for start in STARTS:
        TestBgpInstanceCliProcess.okfail(
            "%s, the default instance is %s, %s" % (command, instance, start)
        )

for start in STARTS:
    for case in ALIAS:
        TestBgpInstanceCliProcess.okfail("bgp community alias, %s, %s" % (case, start))

for start in STARTS:
    for command in ["bgp no-rib", "no bgp no-rib"]:
        TestBgpInstanceCliProcess.okfail("%s, %s" % (command, start))

for start in STARTS:
    for way in WAYS:
        TestBgpInstanceCliProcess.okfail(
            "%s, both instances %s, %s" % (NO_DELAY, way, start)
        )

for default, red in MIXED:
    TestBgpInstanceCliProcess.okfail(
        "%s, the default instance %s, vrf RED %s, all set"
        % (NO_DELAY, WAYS[default], WAYS[red])
    )

TestBgpInstanceCliProcess.okfail("%s 99, both instances started, all set" % NO_DELAY)

for command in INTERFACE:
    for flags in ["both flags clear", "both flags set"]:
        for link in LINKS:
            TestBgpInstanceCliProcess.okfail(
                "%s, the interface is %s, %s" % (command, link, flags)
            )
    for link in LINKS:
        TestBgpInstanceCliProcess.okfail(
            "%s, the interface is %s, no BGP data" % (command, link)
        )

# A link-local next hop registered anew with a zebra that came back.
for link in ["the interface up without carrier", "the interface operative"]:
    TestBgpInstanceCliProcess.okfail(
        "a link-local next hop at a connection to zebra, %s" % link
    )

# The shutdown message of an instance: its bytes, and in how many words.
MESSAGES = [
    "255 bytes in one word",
    "255 bytes in two words",
    "256 bytes in one word",
    "256 bytes in two words",
    "300 bytes in one word",
]

for instance in ["", ", vrf RED"]:
    for message in MESSAGES:
        for start in STARTS:
            TestBgpInstanceCliProcess.okfail(
                "bgp shutdown message, %s%s, %s" % (message, instance, start)
            )
