# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelFamilies(frrtest.TestMultiOut):
    program = "./test_bgp_model_families"


CASES = [
    "families: every family container of each list and kind has exactly one row "
    "that says them",
    "families: every row's container is in exactly the lists and kinds the row says",
    "families: neighbor-defaults enables a family where unset as its row says",
    "families: the families of an instance are the rows of the instance's containers",
    "families: every afi/safi pair has a defined answer, each row is one pair",
    "families: every name and index has a defined answer, the row of no family "
    "where none is",
    "families: the receive RIB of every row is bgpd's (bgp_rib_safi())",
    "families: labeled unicast alone is received into another family's RIB, unicast's",
    "families: labeled unicast and the families no view has are of l3vpn default "
    "only",
    "families: each family has its wire pair and its leaves, as written apart",
    "families: every family of a neighbor has leaves, no other family has",
]

for case in CASES:
    TestBgpModelFamilies.okfail(case)
