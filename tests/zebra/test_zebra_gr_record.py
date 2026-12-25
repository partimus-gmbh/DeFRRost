# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraGrRecord(frrtest.TestMultiOut):
    program = "./test_zebra_gr_record"


CASES = [
    "every order of events, a VRF without EVPN state",
    "every order of two sessions, a VRF without EVPN state",
    "every order of events, the EVPN VRF",
    "every order of two sessions, the EVPN VRF",
    "every order of events, the EVPN VRF changes",
    "every order of two sessions, the EVPN VRF changes",
    "the walks reached more than a few states",
    "a second end in the stale time does not start it anew",
    "a family of the last restart is not complete in the next one",
    "each session ends what it said, in every order of two lives",
]

for case in CASES:
    TestZebraGrRecord.okfail(case)
