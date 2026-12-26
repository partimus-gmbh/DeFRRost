# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnSviWait(frrtest.TestMultiOut):
    program = "./test_evpn_svi_wait"


# the checks of the program, in the order it runs them, the wrong steps in the middle
for case in (
    "every way of looks",
    "each look begins the time anew",
    "the time is never over",
    "the look at the end of the time still goes on",
    "an instance that did not serve gets the time",
    "one that served gets none",
    "the time begins again after its end",
    "it stays over when the SVI is back",
    "a device that goes and is back within the time ends it",
    "outside: up in the default VRF, and the tenant's own one runs",
):
    TestEvpnSviWait.okfail(case)
