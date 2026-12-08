# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraClientSession(frrtest.TestMultiOut):
    program = "./test_zebra_client_session"


# the cases of test_zebra_client_session.c, in the order it runs them
CASES = [
    "a lookup of a protocol and instance finds the newest session",
]

for case in CASES:
    TestZebraClientSession.okfail(case)
