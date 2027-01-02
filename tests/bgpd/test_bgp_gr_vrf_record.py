# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpGrVrfRecord(frrtest.TestMultiOut):
    program = "./test_bgp_gr_vrf_record"


for case in [
    "nothing is kept where all is known and nobody asks",
    "the record in every order of events",
    "nobody looks at the end of the load",
    "nobody looks when the configuration arrives",
    "nobody looks at the connect",
    "nobody looks when the VRF is told",
    "the end of bgpd leaves the record",
    "without its end the record goes",
    "a tenant that follows the EVPN instance has a record",
    "it keeps it at the end of the load",
    "and at the next connection",
    "the record stays while a load runs",
    "it goes when the time of the load is over",
]:
    TestBgpGrVrfRecord.okfail(case)

TestBgpGrVrfRecord.exit_cleanly()
