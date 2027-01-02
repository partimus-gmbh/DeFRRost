# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientVrfStep(frrtest.TestMultiOut):
    program = "./test_zclient_vrf_step"


# The lines are matched in the order the program prints them.
for line in (
    "every state, event, case and kind of client",
    "every sequence of four events of a client with state per VRF",
    "every sequence of four events of a client without state per VRF",
    "what a client has from zebra, by the session that told it",
    "the link of an interface behind an add",
    "every inventory of three sessions, complete or not",
):
    TestZclientVrfStep.okfail(line)
