# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPathHop(frrtest.TestMultiOut):
    program = "./test_bgp_path_hop"


# The checks in the order the program prints them.
for check in [
    "a copy goes where its source goes, and others are told the export's next hop",
    "found: the install takes the next hop of the export",
    "found: the check for own addresses takes that of the export",
    "found: no check for own addresses",
    "found: the next hop of the export is tracked",
    "found: a copy of another family is not valid",
    "found: a link-local next hop without its link",
    "found: an EVPN route of a VRF goes to its VTEP",
    "found: a route without a next hop goes to that of the export",
    "found: a route that came back goes to this router",
    "found: an import map moves the packets",
    "found: the packets go to the SID and not to the next hop",
    "found: an export keeps the next hop of the other family",
    "found: zebra is not told that the source goes elsewhere",
    "found: other routers are told where the packets go",
    "found: an IPv4 address in its mapped form is looked at as IPv6",
    "found: a network goes to the prefix that its import check looks for",
    "found: an update is judged by the next hop that it replaces",
]:
    TestBgpPathHop.okfail(check)
