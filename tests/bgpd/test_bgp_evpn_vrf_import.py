# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnVrfImport(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_vrf_import"


# The checks in the order the program prints them.
for check in [
    "an address of one host, seen from another node",
    "a route without communities names no encapsulation",
    "the encapsulations of every set of communities",
    "the answer is the table's for every combination",
    "the router MAC of a copy is the table's, a refusal gives none",
    "a copy without a gateway IP has a VNI, a usable router MAC and no overlay index",
    "a fact of the other route type changes no answer",
    "every answer is given",
    "a router MAC of zero is never one of this node",
    "the step is the table's for every copy and wish",
    "the copy equals the last wish after every sequence of two",
    "the same wish again does nothing",
]:
    TestBgpEvpnVrfImport.okfail(check)
