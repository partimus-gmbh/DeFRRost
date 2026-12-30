# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisRoutemapObject(frrtest.TestMultiOut):
    program = "./test_isis_routemap_object"


TestIsisRoutemapObject.okfail("an accept gives the area what the map sets")
TestIsisRoutemapObject.okfail(
    "a map without a set gives the area the metric of the redistribution"
)
for end in ("a deny of a later entry", "a deny of a called map"):
    TestIsisRoutemapObject.okfail(f"{end} takes the route away")
    TestIsisRoutemapObject.okfail(f"{end} leaves nothing for the next accept")
TestIsisRoutemapObject.okfail("a redistribution uses the map it names")
TestIsisRoutemapObject.okfail(
    "a redistribution that names another map uses that one alone"
)
TestIsisRoutemapObject.okfail("a redistribution that ends uses no map")
TestIsisRoutemapObject.okfail("a redistribution uses the map that comes after it")
TestIsisRoutemapObject.okfail("such a map has no user behind the end either")
TestIsisRoutemapObject.okfail(
    "the lists that an area names are held before they are there"
)
TestIsisRoutemapObject.okfail(
    "an area that names other lists keeps none of the first ones"
)
TestIsisRoutemapObject.okfail("an area that names no list any more keeps none")
TestIsisRoutemapObject.exit_cleanly()
