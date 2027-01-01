# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDpathWire(frrtest.TestMultiOut):
    program = "./test_bgp_dpath_wire"


for line in [
    "octets written by hand: ",
    "malformed: ",
    "rows of segments: ",
    "the longest attribute: ",
    "shared copies: ",
    "the domains that this node wrote: ",
    "one key for two: ",
    "families: ",
]:
    TestBgpDpathWire.okfail(line)
