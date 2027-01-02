# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cli_timers.c adds to the program, in the
# order the program prints them.
class TestBgpInstanceCliTimers(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"


# Every command of an instance runs in the default instance and in the one
# of a VRF.
INSTANCES = ["", ", vrf RED"]

# The outbound policy of a route reflector, also in a view.
RR_COMMANDS = [
    "bgp route-reflector allow-outbound-policy",
    "no bgp route-reflector allow-outbound-policy",
]
RR_STARTS = ["the policy off", "the policy on"]
ANSWERS = [
    "the clear of a peer cannot clear inbound",
    "the clear of a peer has no such address family",
]
ZEBRA = [
    "zebra was told that BGP restarts gracefully",
    "a peer restarts gracefully",
]

for instance in INSTANCES + [", view BLUE"]:
    for command in RR_COMMANDS:
        for start in RR_STARTS:
            TestBgpInstanceCliTimers.okfail("%s%s, %s" % (command, instance, start))

# Each command once more while the clear of a peer fails.
for answer in ANSWERS:
    for command in RR_COMMANDS:
        for start in RR_STARTS:
            TestBgpInstanceCliTimers.okfail("%s, %s, %s" % (command, answer, start))

# The same with the messages to zebra behind each text, and the messages
# alone. Such a case starts from the policy that its command changes.
for answer in ANSWERS:
    for command, start in zip(RR_COMMANDS, RR_STARTS):
        TestBgpInstanceCliTimers.okfail(
            "%s, %s, %s, %s" % (command, answer, ZEBRA[0], start)
        )

for command, start in zip(RR_COMMANDS, RR_STARTS):
    for zebra in ZEBRA:
        TestBgpInstanceCliTimers.okfail("%s, %s, %s" % (command, zebra, start))

# The timers of an instance.
TIMERS_COMMANDS = [
    "timers bgp 10 30",
    "timers bgp 20 60",
    "timers bgp 0 0",
    "timers bgp 21845 65535",
    "timers bgp 11 30",
    "timers bgp 65535 65535",
    "timers bgp 10 0",
    "timers bgp 1 3",
    "timers bgp 2 3",
    "timers bgp 10 1",
    "timers bgp 10 2",
    "timers bgp 0 2",
    "no timers bgp",
    "no timers bgp 10 30",
    "no timers bgp 10 1",
]
TIMERS_STARTS = ["the timers an instance starts with", "other timers"]

for instance in INSTANCES:
    for command in TIMERS_COMMANDS:
        for start in TIMERS_STARTS:
            TestBgpInstanceCliTimers.okfail("%s%s, %s" % (command, instance, start))

# The update delay of an instance and of the process: the command, where
# it is given and what has an update delay before it.
NOWHERE = "no update delay"
OF_INSTANCE = "an update delay of the instance"
OF_PROCESS = "an update delay of the process"
OF_BOTH = "an update delay of both instances"
DEF = ""
RED = ", vrf RED"

DELAY_CASES = [
    ("update-delay 30", DEF, NOWHERE),
    ("update-delay 30 20", DEF, NOWHERE),
    ("update-delay 3600 1", DEF, NOWHERE),
    ("update-delay 30 30", DEF, OF_INSTANCE),
    ("update-delay 0", DEF, OF_INSTANCE),
    ("update-delay 30 31", DEF, OF_INSTANCE),
    ("update-delay 0 1", DEF, NOWHERE),
    ("update-delay 30 20", RED, NOWHERE),
    ("update-delay 30 31", RED, NOWHERE),
    ("update-delay 30", DEF, OF_PROCESS),
    ("update-delay 30 31", DEF, OF_PROCESS),
    ("update-delay 30", RED, OF_PROCESS),
    ("no update-delay", DEF, OF_INSTANCE),
    ("no update-delay 99 77", DEF, OF_INSTANCE),
    ("no update-delay", DEF, NOWHERE),
    ("no update-delay", RED, OF_INSTANCE),
    ("no update-delay", DEF, OF_PROCESS),
    ("no update-delay 30", RED, OF_PROCESS),
    ("bgp update-delay 30", DEF, NOWHERE),
    ("bgp update-delay 30 20", DEF, NOWHERE),
    ("bgp update-delay 30 30", DEF, NOWHERE),
    ("bgp update-delay 0", DEF, NOWHERE),
    ("bgp update-delay 30 20", DEF, OF_PROCESS),
    (
        "bgp update-delay 30",
        DEF,
        "an update delay of the process and another of an instance",
    ),
    ("bgp update-delay 30 31", DEF, NOWHERE),
    ("bgp update-delay 0 1", DEF, NOWHERE),
    ("bgp update-delay 30 31", DEF, OF_PROCESS),
    ("bgp update-delay 30", DEF, "an update delay of the default instance"),
    ("bgp update-delay 30", DEF, "an update delay of VRF RED"),
    ("bgp update-delay 30", DEF, OF_BOTH),
    ("bgp update-delay 30 31", DEF, OF_BOTH),
    ("bgp update-delay 0", DEF, OF_BOTH),
]

for command, instance, start in DELAY_CASES:
    TestBgpInstanceCliTimers.okfail("%s%s, %s" % (command, instance, start))

# The address families a neighbor is in by default.
FAMILIES = [
    "ipv4-unicast",
    "ipv4-multicast",
    "ipv4-vpn",
    "ipv4-labeled-unicast",
    "ipv4-flowspec",
    "ipv6-unicast",
    "ipv6-multicast",
    "ipv6-vpn",
    "ipv6-labeled-unicast",
    "ipv6-flowspec",
    "l2vpn-evpn",
]
AF_STARTS = [
    "no address family",
    "unicast of IPv4 and IPv6",
    "labeled unicast of IPv4 and IPv6",
]

for instance in INSTANCES:
    for form in ["bgp default ", "no bgp default "]:
        for family in FAMILIES:
            for start in AF_STARTS:
                TestBgpInstanceCliTimers.okfail(
                    "%s%s%s, %s" % (form, family, instance, start)
                )
