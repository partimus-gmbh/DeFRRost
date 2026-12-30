# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseWrites(frrtest.TestMultiOut):
    program = "./test_bgp_clause_writes"


TestBgpClauseWrites.okfail("the metric and the local preference")
TestBgpClauseWrites.okfail("the other fields")
TestBgpClauseWrites.okfail("the labels of an EVPN route")
TestBgpClauseWrites.okfail("the addresses of the next hop")
TestBgpClauseWrites.okfail("the address of the session, and the next hop of an export")
TestBgpClauseWrites.okfail("communities and large communities")
TestBgpClauseWrites.okfail("the front of the AS path")
TestBgpClauseWrites.okfail("the link bandwidth")
