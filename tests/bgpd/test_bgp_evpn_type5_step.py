# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnType5Step(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_type5_step"


# the cases of test_bgp_evpn_type5_step.c, in the order it runs them
LINES = [
    "the end of an instance",
    "the mode off",
    "not valid, removed, history and damped",
    "a prefix announced as unreachable",
    "suppressed by an aggregate",
    "best path mode takes the selected path",
    "imported from EVPN",
    "D-PATH keeps it in the tenant",
    "no L3VNI",
    "the export map",
]
GATEWAY_LINES = [
    "the gateway IP that the map sets",
    "that one without gateway-ip enable",
    "gateway-ip enable",
    "the next hop that the map sets",
    "the next hop of the source",
    "the global address beside a link-local one",
]
FAULTS = [
    "a selection without the pass",
    '"same" without the value',
    "a route restored and not written",
    "the removed route found before the live one",
    "a route made beside one elsewhere",
    "the end of a source leaves its route",
    "the end of a source takes one link of two",
    "the end of a route leaves its link",
    "a new RD leaves a source that waits",
    "another EVPN instance without the walk",
    "the end of the L3VNI leaves a source that waits",
    "the end of the L3VNI leaves the route without a source",
    "a route with a source taken for one without",
    "a setting that no walk names",
    "a map asked for a change of the value alone",
    "the mark of the source not looked at",
    "the mark that the selection has taken forgotten",
    "a walk that leaves a source and no mark",
]

TestBgpEvpnType5Step.okfail("the question, every combination of its facts")
for line in LINES:
    TestBgpEvpnType5Step.okfail("the question without the line: " + line)
TestBgpEvpnType5Step.okfail("the gateway IP, every combination of what decides over it")
for line in GATEWAY_LINES:
    TestBgpEvpnType5Step.okfail("the gateway IP without the line: " + line)
TestBgpEvpnType5Step.okfail("the step, every wish and every route")
TestBgpEvpnType5Step.okfail("an attribute stands, every combination of changes")
for with_map in ("", ", with an export map"):
    TestBgpEvpnType5Step.okfail("every sequence of events" + with_map)
    TestBgpEvpnType5Step.okfail(
        "every sequence, walks leave a prefix that waits" + with_map
    )
for fault in FAULTS:
    TestBgpEvpnType5Step.okfail("found: " + fault)
