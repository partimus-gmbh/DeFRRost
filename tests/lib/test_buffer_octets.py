# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBufferOctets(frrtest.TestMultiOut):
    program = "./test_buffer_octets"


# The lines are matched in the order the program prints them.
for line in (
    "what is put in",
    "lines, with the ends they get",
    "what is dropped is out",
    "each write that takes a part",
):
    TestBufferOctets.okfail(line)
