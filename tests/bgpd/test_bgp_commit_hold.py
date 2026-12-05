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
    "without a hold every act runs at once",
    "a withdrawal goes out at once",
    "an advertisement is recorded, published once at the release",
    "an instance or a VNI ended while held is skipped",
    "an instance whose deletion began is skipped",
    "two eligible paths of one prefix are both published at the release",
    "under best path advertisement the first selected path is published",
    "a source that no longer produces its route is withdrawn at the release",
    "a prefix whose family stopped advertising is withdrawn at the release",
    "the default route is published from its setting",
    "the RT-3 is originated at the release",
    "nested holds act at the outer release",
    "a scoped hold is released on return",
    "the router id change and an RD change of one transaction are one release",
]:
    TestBgpCommitHold.okfail("commit hold, %s" % case)
