# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestZebraServicesEntry(frrtest.TestMultiOut):
    program = "./test_zebra_services_entry"


TestZebraServicesEntry.okfail("no gateway has it")
TestZebraServicesEntry.okfail("it is wanted, the add is out")
TestZebraServicesEntry.okfail("it is still wanted")
TestZebraServicesEntry.okfail("the add is done")
TestZebraServicesEntry.okfail("the kernel repeats it")
TestZebraServicesEntry.okfail("somebody deletes it")
TestZebraServicesEntry.okfail("it is added anew")
TestZebraServicesEntry.okfail("the add is refused")
TestZebraServicesEntry.okfail("it is tried again")
TestZebraServicesEntry.okfail("there is no answer")
TestZebraServicesEntry.okfail("a read finds it")
TestZebraServicesEntry.okfail("it is not wanted, the delete is out")
TestZebraServicesEntry.okfail("the delete is refused")
TestZebraServicesEntry.okfail("it is wanted again")
TestZebraServicesEntry.okfail("no set asks for it, the delete is out")
TestZebraServicesEntry.okfail("the delete is done")
TestZebraServicesEntry.okfail("its object goes")
TestZebraServicesEntry.okfail("another one is wanted")
TestZebraServicesEntry.okfail("it is not, and the add is out")
TestZebraServicesEntry.okfail("the add nobody wants is done")
TestZebraServicesEntry.okfail("an address of the set is seen")
TestZebraServicesEntry.okfail(
    "a left filter, the bridge is the SVI: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter, the bridge is the SVI: it stays until all filters are read"
)
TestZebraServicesEntry.okfail("a left filter, the bridge is the SVI: then it goes")
TestZebraServicesEntry.okfail(
    "a left filter, the bridge is the SVI: nothing of it is left to know"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: it stays until the configuration is there"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: it stays until all filters are read"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: then it goes"
)
TestZebraServicesEntry.okfail(
    "a left filter, the SVI is above the bridge: nothing of it is left to know"
)
TestZebraServicesEntry.okfail("a left filter on no SVI: it stays")
TestZebraServicesEntry.okfail("two sets with one MAC on one SVI")
TestZebraServicesEntry.okfail("the bridge begins to filter by VLAN")
TestZebraServicesEntry.okfail("the bridge began to filter while zebra was away")
TestZebraServicesEntry.okfail("the bridge no longer filters by VLAN")
TestZebraServicesEntry.okfail("the bridge begins to filter by VLAN, vrrp sets")
TestZebraServicesEntry.okfail(
    "the bridge began to filter while zebra was away, vrrp sets"
)
TestZebraServicesEntry.okfail("the bridge no longer filters by VLAN, vrrp sets")
