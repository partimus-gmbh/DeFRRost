# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpAfCli(frrtest.TestMultiOut):
    program = "./test_bgp_af_cli"


# The frame's own cases, in the order the program prints them.
for case in [
    "the stand-ins asked directly",
    "the activations of the fixture",
    "an outbound reset of an established neighbor",
    "a reset of an established neighbor",
    "a flag of an idle neighbor",
]:
    TestBgpAfCli.okfail("the frame, %s" % case)
