# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbFirstNode(frrtest.TestMultiOut):
    program = "./test_nb_first_node"


TestNbFirstNode.okfail(
    "first node: an edit that adds a module sorting first holds the tree by it"
)
TestNbFirstNode.okfail("first node: a copy holds every module of the tree")
TestNbFirstNode.okfail("first node: a replace holds every module of the tree")
TestNbFirstNode.okfail("first node: a diff against the tree sees every module")
