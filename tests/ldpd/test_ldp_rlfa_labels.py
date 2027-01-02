# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestLdpRlfaLabels(frrtest.TestMultiOut):
    program = "./test_ldp_rlfa_labels"


for name in [
    "nobody asked",
    "the answer",
    "the next hop says its label again",
    "the PQ node says its label again",
    "zebra says the route again",
    "a label of a neighbor that is no next hop",
    "another label of the next hop",
    "another label of the PQ node",
    "another next hop",
    "the first next hop again",
    "another next hop that has no label",
    "the first next hop once more",
    "the PQ node withdraws a label it has replaced",
    "the PQ node withdraws it by a wildcard",
    "the next hop withdraws a label it has replaced",
    "the next hop withdraws its label",
    "the next hop has a label again",
    "the PQ node withdraws its label",
    "a label of the next hop while the PQ node has none",
    "the PQ node has a label again",
    "the PQ node withdraws all labels",
    "the PQ node has a label after it",
    "two links to the next hop",
    "the next hop withdraws the address on both links",
    "the next hop says the address on both links",
    "two next hops on an interface that comes up",
    "one of them is left",
    "the label of the next hop is one of a PQ node too",
    "a PQ node by its address",
    "another label of it",
    "it withdraws its label",
    "it has a label again",
    "it withdraws the address",
    "it says the address again",
    "a neighbor that has the address as its LSR ID",
    "another label of the one before",
    "the client is gone",
]:
    TestLdpRlfaLabels.okfail(name)
