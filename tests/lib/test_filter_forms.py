# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFilterForms(frrtest.TestMultiOut):
    program = "./test_filter_forms"


FAMILIES = [
    "ipv4 access-list",
    "ipv6 access-list",
    "mac access-list",
    "ipv4 prefix-list",
    "ipv6 prefix-list",
]

for family in FAMILIES:
    for what in (
        "each form of an entry decides as it says",
        "each form after every other one in one commit",
        "each form after every other one in two commits",
        "a change is one notice, behind the whole entry",
        "the running configuration has the entry as it was typed",
    ):
        TestFilterForms.okfail(family + ": " + what)
