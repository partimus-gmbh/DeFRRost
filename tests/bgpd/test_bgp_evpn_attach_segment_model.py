# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnAttachSegmentModel(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_attach_segment_model"


# The checks in the order the program prints them.
for check in [
    "a segment is local in the instance of the domain alone",
    "a path is linked while the domain is in its instance, and only then",
    "the path of a host is selected by whether its segment is local now",
    "a tenant has the route of a host by whether its segment is local now",
    "a commit that leaves the domain alone leaves the segment",
    "a segment is local at rest where zebra has its port",
    "planted, the paths that came before the domain not linked",
    "planted, a path linked to a segment that is local not asked again",
    "planted, a path linked without the domain",
    "planted, a path linked again while the domain leaves",
    "planted, a path that no tenant takes not linked",
    "planted, a segment taken from zebra without the domain",
    "planted, a local segment left behind",
    "planted, the paths unlinked before the segment ends",
    "planted, linked paths left behind",
    "planted, a removed path that waits for its end left linked",
    "planted, a segment that a new zebra left out kept",
    "planted, a segment of an old zebra kept without the VRF",
    "planted, a path selected by a segment of another instance",
]:
    TestBgpEvpnAttachSegmentModel.okfail(check)
