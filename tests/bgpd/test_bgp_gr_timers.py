# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrTimers(frrtest.TestMultiOut):
    program = "./test_bgp_gr_timers"


for timer in [
    "selection deferral timer",
    "route selection timer",
    "tier-2 selection deferral timer",
]:
    TestBgpGrTimers.okfail("%s: armed" % timer)
    TestBgpGrTimers.okfail("%s: not scheduled after the end of the instance" % timer)
    TestBgpGrTimers.okfail("%s: its argument is freed" % timer)

TestBgpGrTimers.okfail("two instances: the end of the other one leaves the timer")

TestBgpGrTimers.okfail("routes end behind the timers: the table completed")
TestBgpGrTimers.okfail("routes end behind the timers: no argument is left")
TestBgpGrTimers.okfail("routes end behind the timers: no timer is started")
TestBgpGrTimers.okfail("instance that is there: the selection deferral starts")
TestBgpGrTimers.okfail("instance that is there: the timers show their own names")
TestBgpGrTimers.okfail("instance that ended: no selection deferral starts")
TestBgpGrTimers.okfail("instance that ended: no wait is open")
TestBgpGrTimers.okfail("instance that ended: no tier-2 selection deferral starts")
TestBgpGrTimers.okfail("instance that ended: no tier-2 wait is open")
TestBgpGrTimers.okfail("selection deferral that expires: the wait ended")
TestBgpGrTimers.okfail("selection deferral that expires: its argument is freed")

for restart in ["", ", without a graceful restart of bgpd"]:
    for table in ["IPv4 Unicast", "L2VPN EVPN"]:
        tiers = "two tiers, %s%s" % (table, restart)
        TestBgpGrTimers.okfail(tiers)
        TestBgpGrTimers.okfail("%s, routes wait for their installation" % tiers)

for neighbors in [
    "a neighbor of another AS and one of this",
    "a neighbor that is near and one far away",
    "two neighbors of this AS",
    "a new neighbor of this AS",
    "a new neighbor of another AS",
    "three neighbors",
    "a new third neighbor",
]:
    for load in ["", ", no load ends"]:
        for table in ["IPv4 Unicast", "L2VPN EVPN"]:
            for restart in ["", ", bgpd restarts gracefully"]:
                TestBgpGrTimers.okfail(
                    "who is waited for, %s%s%s: %s" % (neighbors, restart, load, table)
                )

for table in ["IPv4 Unicast", "L2VPN EVPN"]:
    for restart in ["", ", bgpd restarts gracefully"]:
        TestBgpGrTimers.okfail(
            "End-of-RIB of one before the session of the other%s: %s" % (restart, table)
        )

for commit in [
    "restarter without a neighbor",
    "a neighbor that inherits comes",
    "the only neighbor is disabled",
    "one that inherits comes beside it",
    "another one takes the place of that",
    "both are disabled",
    "the last neighbor goes",
    "the mode moves to a neighbor",
    "a disabled neighbor alone comes with the mode",
    "neither has it",
]:
    TestBgpGrTimers.okfail("the record at zebra: %s" % commit)

for mode in [
    "none",
    "helper",
    "disable",
    "none again",
    "restarter",
    "the mode of all instances",
    "helper beside it",
    "the mode of a neighbor",
]:
    TestBgpGrTimers.okfail("a mode of its own: %s" % mode)

for when in ["before the load", "behind the load", "behind a later commit", "never"]:
    TestBgpGrTimers.okfail("a VRF named %s: its instance is a tenant" % when)
    TestBgpGrTimers.okfail(
        "a VRF named %s: a tenant also while the transport is off" % when
    )
    TestBgpGrTimers.okfail("a VRF named %s: its table has an end for zebra" % when)
    TestBgpGrTimers.okfail("a VRF named %s: the record at zebra" % when)

for commit in [
    "the neighbor is shut",
    "the neighbor goes",
    "the neighbor loses the family",
    "the neighbor does without graceful restart",
    "another neighbor takes its place",
    "the instance is changed elsewhere",
]:
    TestBgpGrTimers.okfail("a commit in the wait: %s" % commit)

for given in ["the family", "graceful restart"]:
    TestBgpGrTimers.okfail(
        "a commit gives %s to another neighbor: it is waited for" % given
    )

for case in [
    "a session without graceful restart behind the end: no End-of-RIB is expected",
    "a neighbor of a range: zebra keeps the routes before it comes",
    "a neighbor of a range without graceful restart: zebra keeps no routes",
    "a neighbor of a range without graceful restart: zebra keeps none of a tenant",
    "a neighbor of a range went: zebra keeps the routes",
    "a neighbor of a range went: zebra keeps those of a tenant",
    "a neighbor of a range: a table waits for it",
    "a neighbor of a range went: no table waits for it",
    "a broken packet: its thread tells zebra nothing",
    "a broken packet: the main loop tells zebra",
]:
    TestBgpGrTimers.okfail(case)

for timer in ["restart timer", "long-lived stale timer"]:
    TestBgpGrTimers.okfail("configured neighbor, %s: waits" % timer)
    TestBgpGrTimers.okfail("configured neighbor, %s: stays, and waits no more" % timer)

for timer in ["restart timer", "long-lived stale timer"]:
    TestBgpGrTimers.okfail("neighbor of a range, %s: waits" % timer)
    TestBgpGrTimers.okfail(
        "neighbor of a range, %s: goes with the end of the wait" % timer
    )
