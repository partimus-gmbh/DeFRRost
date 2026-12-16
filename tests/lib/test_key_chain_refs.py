# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestKeyChainRefs(frrtest.TestMultiOut):
    program = "./test_key_chain_refs"


BFD_PLACES = [
    "frr-bfd profile",
    "frr-bfd single hop",
    "frr-bfd multi hop",
]
ISIS_PLACES = ["frr-isisd area", "frr-isisd domain", "frr-isisd circuit"]
BFD_CASES = [
    "a chain of frr-key-chain that exists",
    "a chain that does not exist",
    "a chain deleted as its user is added",
    "a chain in use deleted in a later commit",
    "a chain deleted with its user",
    "a user moved to another chain, the first deleted",
    "the first chain deleted once the user moved",
    "a chain of ietf-key-chain",
    "a chain of each model",
    "a classic chain and its user moved to frr-key-chain in one commit",
]
ISIS_CASES = [
    "a chain of frr-key-chain that exists",
    "a chain that does not exist",
    "a chain deleted as its user is added",
    "a chain in use deleted in a later commit",
    "a chain of ietf-key-chain",
    "a chain of each model",
    "a classic chain and its user moved to frr-key-chain in one commit",
]

for place in BFD_PLACES:
    for case in BFD_CASES:
        TestKeyChainRefs.okfail("%s: %s" % (place, case))
for place in ISIS_PLACES:
    for case in ISIS_CASES:
        TestKeyChainRefs.okfail("%s: %s" % (place, case))
