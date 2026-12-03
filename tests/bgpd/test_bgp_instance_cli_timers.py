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
