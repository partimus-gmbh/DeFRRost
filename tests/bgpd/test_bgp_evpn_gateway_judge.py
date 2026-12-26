# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnGatewayJudge(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_gateway_judge"


# The checks in the order the program prints them.
for check in [
    "the verdict over all it is made of",
    "what a host route is made of",
    "what the paths are told",
    "a change of the mode gives other marks",
    "a summary of another protocol can circle, by its known limit",
    "no change comes back to itself",
    "the end does not depend on the order or on where it began",
    "a host route that is sent again is the one that was sent",
    "no path is valid that was not judged so",
    "a path is valid by the verdict and by what it hides",
    "a verdict is what a judgment from nothing gives",
    "a restart of zebra that keeps its routes takes no path away",
    "the paths know the last answer",
    "a restart of bgpd ends with every gateway judged",
    "a key is of a gateway that is there",
    "fault found: a route that hides a gateway is used",
    "fault found: an aggregate stands in front of a gateway",
    "fault found: a leaked copy stands in front of a gateway",
    "fault found: a replay asks the table map about the best path only",
    "fault found: a path is made valid",
    "fault found: a path that comes back is valid",
    "fault found: the walk looks at the address itself",
    "fault found: a new path takes the verdict and not what it hides",
    "fault found: a connected prefix that is said twice counts twice",
    "fault found: a connected prefix that comes later is not looked at",
    "fault found: a route that is not known yet is no source",
    "fault found: a lost domain waits for what zebra does not know",
    "fault found: the answer goes with its device",
    "fault found: the devices of two next hops are not looked at",
    "fault found: an answer is compared with the one before it",
    "fault found: a path that hides from now on is not looked at",
    "fault found: the end of a restart does not count what waits",
    "fault found: the count of answers starts again with a question",
    "fault found: a drained domain looks for its gateways in its table",
    "fault found: a gateway that ends in a run stays on its list",
    "fault found: a change of the mode judges no gateway",
    "fault found: a change of the mode sends no host route again",
    "fault found: a host route is marked as if every mode was strict",
]:
    TestBgpEvpnGatewayJudge.okfail(check)
