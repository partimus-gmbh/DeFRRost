# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestEvpnLeaseFile(frrtest.TestMultiOut):
    program = "./test_evpn_lease_file"


# The lines are matched in the order the program prints them.
for line in (
    "without a file it waits, and says why",
    "a writer that was not seen is a break, told once",
    "at the deadline it waits",
    "a renewal is seen",
    "a break is told once",
    "a writer that stands lives, up to its deadline",
    "a writer that was killed is gone, whatever its deadline",
    "the next writer is a break, also with the same count",
    "a writer that takes the place of a living one is a break",
    "a writer that ends leaves the file without a lock",
    "a dead writer that was not seen before waits",
    "a file of another length waits, and is not kept open",
    "a file that went waits",
    "a writer that cannot make the file says so and holds nothing",
    "and makes it at the next try, over what is left of another one",
    "two writers that start at once have a file each",
    "the one in place has a writer that lives",
    "without a clock that goes on while the machine sleeps there is no file",
    "and a file that is there says nothing",
    "the clock goes on and is not 0",
):
    TestEvpnLeaseFile.okfail(line)
