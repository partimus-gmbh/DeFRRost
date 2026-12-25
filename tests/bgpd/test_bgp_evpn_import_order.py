# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnImportOrder(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_import_order"


for rule in [
    "a bridge domain that waits for no walk has every route it imports",
    "none has a route that is gone or has another route target",
    "one that is not live is in no walk",
    "a step is due while a bridge domain waits, and only then",
    "without events two walks serve everybody",
    "bridge domains that wait together cost one walk",
]:
    TestBgpEvpnImportOrder.okfail(rule)
