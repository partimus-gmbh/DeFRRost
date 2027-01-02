# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestDplaneKeys(frrtest.TestMultiOut):
    program = "./test_dplane_keys"


TestDplaneKeys.okfail("one key, every pair of lifetimes at every boundary")
TestDplaneKeys.okfail("the key that signs goes first")
TestDplaneKeys.okfail(
    "the key that signs, then the others that hold, then those that will"
)
TestDplaneKeys.okfail("keys that hold before keys that will, in the chain's order")
TestDplaneKeys.okfail("keys that will hold fill the room left")
TestDplaneKeys.okfail("a key that held and holds no more is left out")
TestDplaneKeys.okfail(
    "a key that cannot go on the wire is left out, also when it signs"
)
TestDplaneKeys.okfail("a message that holds every key is not truncated")
TestDplaneKeys.okfail("no key")
