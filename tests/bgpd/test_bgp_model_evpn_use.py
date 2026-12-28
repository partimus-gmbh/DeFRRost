# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnUse(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_use"


# The cases in the order the program prints them.
for case in [
    "every row with every fact has the use that is due",
    "what waits has a reason, nothing else has one",
    "the settings of this program are of rows of bgpd alone",
    "every row of bgpd alone but a segment's has a setting here",
    "a disabled transport has the domain's words",
    "an underlay without BGP has the domain's words",
    "every tree is one of the schema",
    "a refused setting is refused by the rules, in their words",
    "every other setting is taken",
    "the list names what waits and nothing else",
]:
    TestBgpModelEvpnUse.okfail(case)
