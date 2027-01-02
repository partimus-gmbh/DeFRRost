# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZclientVrfSession(frrtest.TestMultiOut):
    program = "./test_zclient_vrf_session"


# The lines are matched in the order the program prints them.
for line in (
    "every history of three changes from a connected client",
    "every history of three changes from a client that is away",
    "every history of three changes from a client with every name configured",
    "every history of three changes from a broken first inventory",
    "long histories",
    "an add that contradicts the first inventory is dropped",
    "a session without state per VRF goes on as told",
    "an auxiliary session leaves the VRFs alone",
):
    TestZclientVrfSession.okfail(line)
