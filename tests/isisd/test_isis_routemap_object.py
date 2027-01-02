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
TestIsisRoutemapObject.exit_cleanly()
