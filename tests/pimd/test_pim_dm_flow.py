# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimDmFlow(frrtest.TestMultiOut):
    program = "./test_pim_dm_flow"


for case in (
    "each promise is kept",
    "a Prune at the end of a flow is seen",
    "a Prune without an end is seen",
    "a Graft that is sent once is seen",
    "a timer of a sparse flow is seen",
    "a flow forgotten while it is pruned is seen",
    "a deadline without a timer is seen",
    "no Graft of a flow that turns dense is seen",
    "no answer to the Prune Indicator is seen",
    "a member behind a Prune is seen",
    "a State Refresh of an unknown flow is seen",
    "a Prune that does not wait for a Join is seen",
    "no answer to the Prune of another router is seen",
    "no word of the end of the wait is seen",
    "a Join behind that of another router is seen",
    "a wait for a router that left is seen",
    "a wait that ends before the Join of the last router is seen",
):
    TestPimDmFlow.okfail(case)
TestPimDmFlow.exit_cleanly()
