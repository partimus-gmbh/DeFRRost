# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnEndpoint(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_endpoint"


# the checks of test_zebra_evpn_endpoint.c, in the order it runs them
CASES = [
    "endpoint: every answer of the record, the mode and the table",
    "endpoint: the VRF of the lower link and the declaration",
    "endpoint: no device, no record, another kind",
    "bridge: settled when the record, the interface and the instance name one",
    "look: what bgpd was told decides what is withdrawn",
    "fault: a master is followed by its index alone",
    "fault: the walk over masters goes on",
    "fault: a mismatch is told with an unknown VRF",
    "router MAC: the form of each next hop for each source",
    "router MAC: every order of adds, leaves, sources and what the kernel had",
    "fault: the next hop that leaves is compared in the kernel's form",
    "fault: an add with the same form does not change the choice",
    "fault: a survivor with the same form does not change the choice",
    "fault: the survivor is not the first in order",
    "fault: a restored row is converted",
    "fault: a restored router MAC stays one after an add",
    "fault: a restored row stays when its next hop leaves",
    "walk: an L2 instance, every source and bridge",
    "walk: an L2 instance, every source and group",
    "walk: two L2 instances on a single device",
    "walk: two L2 instances on a single device, with groups",
    "walk: two L2 instances on a device each",
    "walk: an L2 instance that goes from device to device",
    "walk: an L3 instance and a router MAC",
    "walk: an L2 and an L3 instance on a single device",
    "walk: an L2 instance whose bridge begins to filter VLANs",
    "walk: an L3 instance whose bridge begins to filter VLANs",
    "fault: an unknown source is taken as none",
    "fault: the pair is replaced before PIM's entry is given back",
    "fault: an IPv6 source is a pair for PIM",
    "fault: the bell rings before the handler",
    "fault: no bell",
    "fault: an up without a look",
    "fault: the look before an up takes the place of its message",
    "fault: a look at a bind announces",
    "fault: a look does not wait for the bridge",
    "fault: the wait asks the number of the bridge alone",
    "fault: a bind takes the pair before the bridge is settled",
    "fault: a sender does not ask whether a pair is held",
    "fault: a bridge that is seen late wakes nobody",
    "fault: a withdrawal asks whether the instance is up",
    "fault: the base is kept without a source",
    "fault: an instance without a source becomes the base",
    "fault: one that loses its source next becomes the base",
    "fault: the last source goes without an election",
    "fault: the election runs for a look only",
    "fault: the election runs for the last instance that goes down",
    "fault: a segment is deleted before its VNIs",
]

for case in CASES:
    TestZebraEvpnEndpoint.okfail(case)
