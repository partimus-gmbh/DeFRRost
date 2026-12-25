# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestZebraFpmRouterMac(frrtest.TestMultiOut):
    program = "./test_zebra_fpm_router_mac"


TestZebraFpmRouterMac.okfail("an L3 VNI without a router MAC")
TestZebraFpmRouterMac.okfail("the row of an earlier zebra")
TestZebraFpmRouterMac.okfail("nothing happens")
TestZebraFpmRouterMac.okfail("it is behind another VTEP")
TestZebraFpmRouterMac.okfail("behind an IPv6 VTEP")
TestZebraFpmRouterMac.okfail("the L3 VNI has no device")
TestZebraFpmRouterMac.okfail("it has one again")
TestZebraFpmRouterMac.okfail("the device is in no bridge")
TestZebraFpmRouterMac.okfail("it is back in the bridge")
TestZebraFpmRouterMac.okfail("the router MAC goes")
TestZebraFpmRouterMac.okfail("an earlier one without a VLAN")
TestZebraFpmRouterMac.okfail("without a VLAN behind another VTEP")
TestZebraFpmRouterMac.okfail("it goes too")
