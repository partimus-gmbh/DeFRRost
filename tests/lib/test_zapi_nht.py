# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZapiNht(frrtest.TestMultiOut):
    program = "./test_zapi_nht"


# the cases of test_zapi_nht.c, in the order it runs them
CASES = [
    "a register and an unregister carry both flag bytes and the id",
    "zebra stores a register's id and leaves the registration's flags",
    "the RIB's answer: it says which bridge domain the address is in, a policy's does not",
    "the RIB's answer: the header at its offset, today's bytes after it, decoded",
    "the policy's fallback: the header at its offset, today's bytes after it, decoded",
    "the RIB's empty answer: the header at its offset, today's bytes after it, decoded",
    "a RIB answer past 65535 bytes ends at the last next hop that fits, with its count",
    "the policy's answer: the header at its offset, today's bytes after it, decoded",
    "the policy's answer without next hops: the header, then today's bytes, refused",
    "204 IPv6 next hops, 203 with ten labels and one with eight, fit with the header",
    "the policy's answer with all next hops and labels: each one is there",
]

for case in CASES:
    TestZapiNht.okfail(case)
