# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraGrSweep(frrtest.TestMultiOut):
    program = "./test_zebra_gr_sweep"


# the cases of test_zebra_gr_sweep.c, in the order it runs them
CASES = [
    "the count tells old from new in every order of two clients' events",
    "the count does so past 32 bits",
    "nothing is older than the end of a client that never ended",
    "a route sent in the second of the session's end and not again goes",
    "a route the next session sent in the second of the end stays",
    "a client that does not come back loses the route of its last second",
    "a second end before the first sweep: the routes of both sessions go",
    "a second end before the first sweep: what only the second session sent goes",
    "a second end before the first sweep: what the third session sent stays",
    "an instance's restart sweeps its own routes",
    "an instance's restart keeps the routes of another one",
    "the other instance's restart goes by its own end",
    "the restart of an instance above 255 sweeps its routes",
    "the end of an instance above 255 takes its routes",
    "the end of an instance above 255 keeps those of another one",
    "a route read at zebra's start and not sent goes when its client is complete",
    "a route read at zebra's start and sent again stays",
    "the start of zebra sweeps a route it read then",
    "the start of zebra keeps a route the kernel named later in that second",
    "the start of zebra keeps a route the kernel named later",
    "a remote MAC read back from the kernel is there",
    "a remote MAC read back from the kernel and not sent goes",
    "a remote MAC sent after the start stays",
]

for case in CASES:
    TestZebraGrSweep.okfail(case)
