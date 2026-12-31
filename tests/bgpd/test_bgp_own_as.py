# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpOwnAs(frrtest.TestMultiOut):
    program = "./test_bgp_own_as"


# The checks in the order the program prints them.
for check in [
    "no path is an empty one",
    "paths by hand",
    "the facts of every path",
    "an empty segment says nothing",
    "the count is that of the loop functions",
    "the decision over every path and allowance",
    "paths of more than one full segment",
    "a local AS that receipt put in front",
    "the receipt of every path",
    "the AS that receipt puts in front",
    "every stored path under every local-as",
    "each wrong word of a path is found",
    "no version is given twice",
    "one change that receipt and VRF answer differently",
    "every change of the setting of a stored route",
    "each planted fault is found",
]:
    TestBgpOwnAs.okfail(check)
