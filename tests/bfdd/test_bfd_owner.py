# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdOwner(frrtest.TestMultiOut):
    program = "./test_bfd_owner"


TestBfdOwner.okfail("a slower client does not degrade a stricter one")
TestBfdOwner.okfail("an explicit slower value overrides the client's own profile")
TestBfdOwner.okfail("a client with only a profile against a client with only values")
TestBfdOwner.okfail("a missing profile asks for the defaults until it appears")
TestBfdOwner.okfail("the default takes part in the minimum")
TestBfdOwner.okfail("the largest minimum TTL, where it applies")
TestBfdOwner.okfail("active beats passive")
TestBfdOwner.okfail("the log of session changes where any client has it")
TestBfdOwner.okfail(
    "admin-down, demand, echo and authentication from the first profile"
)
TestBfdOwner.okfail("an entry or one client as before")
TestBfdOwner.okfail(
    "an entry without a profile runs with none, whatever its clients name"
)
TestBfdOwner.okfail("the C bit where any client asks for it")
TestBfdOwner.okfail("every sequence of events ends in the rule's answer for its facts")
TestBfdOwner.okfail(
    "every order of events that ends in the same facts gives the same answer"
)
TestBfdOwner.okfail("every fact state is reached")
