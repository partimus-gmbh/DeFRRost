# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpCommitHold(frrtest.TestMultiOut):
    program = "./test_bgp_commit_hold"


# The cases in the order the program prints them.
for case in [
    "records and phases in order",
    "an object recorded twice acts once",
    "a change of the receive setting acts once, with and without the full install",
    "without a hold every act runs at once",
    "a withdrawal is recorded, asked for again at the release",
    "an advertisement is recorded, asked for once at the release",
    "an instance or a VNI ended while held is skipped",
    "a VNI made again while held does not take the acts of the one that ended",
    "a VNI made again while held does only the acts it recorded",
    "an instance whose deletion began is skipped",
    "the default route is asked for at the release",
    "the flood modes of a transaction are one walk, before the L2VNIs advertise",
    "a withdrawal of one VRF takes no route another VRF published under its RD",
    "nested holds act at the outer release",
    "a scoped hold is released on return",
    "the router id change and an RD change of one transaction are one release",
]:
    TestBgpCommitHold.okfail("commit hold, %s" % case)
