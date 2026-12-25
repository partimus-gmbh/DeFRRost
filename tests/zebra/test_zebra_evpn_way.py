# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnWay(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_way"


for case in [
    "every combination has a row",
    "every row decides a combination",
    "every outcome is sound",
    "the decision is the table's",
    "each part of an offer asks for a look",
    "goes up or down",
    "another SVI",
    "another VXLAN device",
    "the VXLAN device in another VRF",
    "another source",
    "a single device or one of its own",
    "each event asks for a look",
    "one request",
    "a second request waits with the first",
    "a gain behind a request that waits",
    "a request behind a gain that waits",
    "all routes behind a gain that waits",
    "a gain behind all routes",
    "the VRF ends while a gain waits",
    "nothing is left behind a look",
    "a request while the look runs",
    "each event leaves the routes right",
    "two events and one look",
    "two events, a look between them",
    "an event while the look runs",
]:
    TestZebraEvpnWay.okfail(case)
