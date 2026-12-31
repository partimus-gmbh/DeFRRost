# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfRedistSource(frrtest.TestMultiOut):
    program = "./test_ospf_redist_source"


for own in (
    "no route",
    "a static route",
    "a kernel route",
    "a route that nobody asks for",
):
    TestOspfRedistSource.okfail(
        f"two events from every state with {own} in the own table"
    )
TestOspfRedistSource.okfail("every pair of events ran")
for case in (
    "the default route of the first table",
    "that of the other table follows it",
    "none is left behind the last table",
    "always: the default route of the first table",
    "always: that of the other table follows it",
    "always: the one of the setting is the last",
    "a next hop of IPv6 is no address of IPv4",
):
    TestOspfRedistSource.okfail(case)
TestOspfRedistSource.exit_cleanly()
