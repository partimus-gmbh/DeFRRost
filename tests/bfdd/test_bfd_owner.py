# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdOwner(frrtest.TestMultiOut):
    program = "./test_bfd_owner"


TestBfdOwner.okfail("named cases of the rule")
TestBfdOwner.okfail("every sequence of events ends in the rule's answer for its facts")
TestBfdOwner.okfail(
    "every order of events that ends in the same facts gives the same answer"
)
TestBfdOwner.okfail("every fact state is reached")
