# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfRoutemapObject(frrtest.TestMultiOut):
    program = "./test_ospf_routemap_object"


TestOspfRoutemapObject.okfail("an accept gives the route what the map sets")
TestOspfRoutemapObject.okfail("the same accept again changes nothing")
TestOspfRoutemapObject.okfail("a deny of a later entry leaves the route alone")
TestOspfRoutemapObject.okfail("a deny of a called map leaves the route alone")
TestOspfRoutemapObject.okfail("a minimum of an earlier walk does not lift the metric")
TestOspfRoutemapObject.okfail("a maximum of an earlier walk does not cut the metric")
TestOspfRoutemapObject.okfail("a map without a set gives the route its own values")
TestOspfRoutemapObject.okfail("without a map the route has its own values")
TestOspfRoutemapObject.okfail("a route that loses its map is told as changed")
TestOspfRoutemapObject.okfail("a route without a map is told as unchanged")
TestOspfRoutemapObject.okfail(
    "the same tag of zebra is nothing new under a map that sets one"
)
TestOspfRoutemapObject.okfail(
    "a new tag of zebra is new, also the one that the map sets"
)
TestOspfRoutemapObject.okfail("without the map the route has the new tag")
for end in ("an accept", "a deny of a later entry", "a deny of a called map"):
    TestOspfRoutemapObject.okfail(f"default: {end} leaves the route alone")
    TestOspfRoutemapObject.okfail(f"default: {end} leaves the default route alone")
TestOspfRoutemapObject.exit_cleanly()
