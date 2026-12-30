# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6RoutemapObject(frrtest.TestMultiOut):
    program = "./test_ospf6_routemap_object"


TestOspf6RoutemapObject.okfail("an accept gives the route what the map sets")
TestOspf6RoutemapObject.okfail("a map without a set gives the route its own values")
for end in ("a deny of a later entry", "a deny of a called map"):
    TestOspf6RoutemapObject.okfail(f"{end} takes the route away")
    TestOspf6RoutemapObject.okfail(f"{end} leaves nothing for the next accept")
TestOspf6RoutemapObject.okfail(
    "an area whose lists nothing defines is configured all the same"
)
TestOspf6RoutemapObject.okfail("the lists of an area end with it")
TestOspf6RoutemapObject.okfail(
    "the values that each rule takes are those of the list, and the table says so"
)
TestOspf6RoutemapObject.exit_cleanly()
