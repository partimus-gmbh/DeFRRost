# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestPimStateRefresh(frrtest.TestMultiOut):
    program = "./test_pim_staterefresh"


TestPimStateRefresh.okfail("originate: pruned interface sets P")
TestPimStateRefresh.okfail("originate: forwarding interface clears P")
TestPimStateRefresh.okfail("originate: interface that lost the assert is skipped")
TestPimStateRefresh.okfail("forward: pruned interface sets P")
TestPimStateRefresh.okfail("forward: forwarding interface clears P")
TestPimStateRefresh.okfail("forward: TTL 2 is forwarded with the prune state")
TestPimStateRefresh.okfail("forward: TTL 1 is heard and not forwarded")
TestPimStateRefresh.okfail("forward: TTL 0 is heard and not forwarded")
TestPimStateRefresh.okfail("forward: interface that lost the assert is skipped")
