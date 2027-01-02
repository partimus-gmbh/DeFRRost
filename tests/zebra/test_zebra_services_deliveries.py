# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestZebraServicesDeliveries(frrtest.TestMultiOut):
    program = "./test_zebra_services_deliveries"


TestZebraServicesDeliveries.okfail("8,000 deliveries")
TestZebraServicesDeliveries.okfail(
    "no other device of the bridge domain has the address"
)
TestZebraServicesDeliveries.okfail(
    "1,000 tenants with one address ask about their own devices"
)
TestZebraServicesDeliveries.okfail(
    "another device of the bridge domain has the address"
)
TestZebraServicesDeliveries.okfail("the answers")
TestZebraServicesDeliveries.okfail(
    "100,000 questions look at the deliveries of their key"
)
