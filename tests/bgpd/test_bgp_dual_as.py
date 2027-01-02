# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpDualAs(frrtest.TestMultiOut):
    program = "./test_bgp_dual_as"


TestBgpDualAs.okfail("a refusal changes the AS")
TestBgpDualAs.okfail("two refusals of one attempt change it once")
TestBgpDualAs.okfail("a refusal beside the session changes nothing")
TestBgpDualAs.okfail("the session has the AS of its OPEN")
TestBgpDualAs.okfail("an AS that is no longer configured changes nothing")
TestBgpDualAs.okfail("the next OPEN has not the AS that was refused last")
TestBgpDualAs.okfail("the AS that the other router takes stays")
TestBgpDualAs.okfail("one refusal on either connection is enough")
TestBgpDualAs.okfail("the AS in use is that of the session")
