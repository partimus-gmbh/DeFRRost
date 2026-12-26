# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRoutemapObject(frrtest.TestMultiOut):
    program = "./test_zebra_routemap_object"


ENDS = ("an accept", "a deny of a later entry", "a deny of a called map")

for user in ("ip protocol", "ip import-table", "ip nht"):
    for end in ENDS + ("an accept without a source",):
        TestZebraRoutemapObject.okfail(f"{user}: {end} leaves the next hop alone")
        if user == "ip protocol":
            source = "the source" if end == "an accept" else "no source"
            TestZebraRoutemapObject.okfail(f"{user}: {end} gives {source}")

TestZebraRoutemapObject.exit_cleanly()
