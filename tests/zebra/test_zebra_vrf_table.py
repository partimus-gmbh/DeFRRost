# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraVrfTable(frrtest.TestMultiOut):
    program = "./test_zebra_vrf_table"


for case in [
    "default beside red: red's table is the one of the route",
    "default beside red: the default VRF has no table that is gone",
    "default beside red: the next route is in the table",
    "default beside red: a route by the table's number outlives the VRF",
    "default beside red: it goes when it is withdrawn",
    "default beside red: ran to the end",
    "blue beside red: both routes are in red's table",
    "blue beside red: red keeps its table",
    "blue beside red: with its own route alone",
    "blue beside red: which goes when it is withdrawn",
    "blue beside red: ran to the end",
    "table of none: blue's route is before the default VRF's",
    "table of none: blue goes, the default VRF still has the table",
    "table of none: and forwards by its own route",
    "table of none: ran to the end",
    "start of zebra, no VRF ends: it is not over early",
    "start of zebra, no VRF ends: it is over once",
    "start of zebra, a VRF ends: it is not over early",
    "start of zebra, a VRF ends: it is over once",
    "start of zebra, a VRF ends that has routes: it is not over early",
    "start of zebra, a VRF ends that has routes: it is over once",
    "start of zebra, a VRF gets a new device: it is not over early",
    "start of zebra, a VRF gets a new device: it is over once",
    "start of zebra, two VRFs end: it is not over early",
    "start of zebra, two VRFs end: it is over once",
    "start of zebra: ran to the end",
    "end of zebra at its start: the start is not finished",
    "end of zebra at its start: ran to the end",
    "end of zebra at its start, its routes stay: the start is not finished",
    "end of zebra at its start, its routes stay: ran to the end",
    "a node waits: it is in the queue",
    "a node waits: blue's route is gone with blue",
    "a node waits: nothing is left of it after the queue",
    "a node waits: red's table takes a route",
    "a node waits: nothing is left of it when red ends before the queue runs",
    "a node waits: ran to the end",
    "a next hop on a default route: blue's route resolves it",
    "a next hop on a default route: it is not resolved without blue",
    "a next hop on a default route: ran to the end",
    "every order: each VRF finds the table zebra has, each table a VRF",
    "every order: ran to the end",
    "every order: each VRF finds the table zebra has, each table a VRF",
    "every order, the queue waits: ran to the end",
]:
    TestZebraVrfTable.okfail(case)

TestZebraVrfTable.exit_cleanly()
