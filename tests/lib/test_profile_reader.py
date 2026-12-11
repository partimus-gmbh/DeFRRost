# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestProfileReader(frrtest.TestMultiOut):
    program = "./test_profile_reader"


CASES = [
    "faults: a value that is no value of the leaf's type",
    "faults: a value of the datacenter block that does not parse",
    "faults: a block of an unknown profile",
    "faults: a leaf without a traditional block",
    "faults: a key of a leaf without a block",
    "faults: a key read as another type",
    "faults: a key of no leaf",
    "faults: a leaf with blocks and a YANG default",
    "faults: a mandatory leaf with blocks",
    "faults: a config false leaf with blocks",
    "faults: a leaf with blocks below an RPC, an action or a notification",
    "faults: a leaf of type empty with blocks",
    "faults: two blocks of one profile",
    "faults: a block on a node that is no leaf",
    "faults: a block on the type of a leaf",
    "faults: a block on the type of a typedef",
    "faults: a block on the module",
    "faults: no other fault",
    "faults: a leaf with a fault is not read",
    "faults: the keys that do not resolve hold no leaf",
    "keys: every key of a leaf with blocks resolves",
    "traditional: the values of the traditional blocks",
    "datacenter: the values of the datacenter blocks",
    "datacenter: a leaf without a datacenter block takes traditional's",
    "nodes: a grouping's leaf answers under both paths",
    "nodes: a node without a block has no leaf",
    "nodes: the value follows the active profile",
    "named: the value of each profile whichever is active",
    "named: the active profile does not change the named one",
    "named: a profile without a block takes its base profile's",
    "named: an unknown profile reads as traditional",
    "below: a leaf with blocks and the containers above it",
    "below: no node without a profile leaf",
    "profiles: traditional and datacenter, from the identities",
    "context: no key holds a leaf after the context is gone",
    "context: a new context reads the same",
    "context: the leaves of the new context answer",
    "keys: without the unsound keys only the module's own faults stay",
]

for case in CASES:
    TestProfileReader.okfail(case)
