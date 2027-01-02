# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRedistStep(frrtest.TestMultiOut):
    program = "./test_zebra_redist_step"


for case in (
    "a route is given when the kernel took it",
    "nothing changes while an answer is to come",
    "without one to come the route that the kernel took in between is given",
    "the route that the kernel has still stays",
    "a route that the kernel has no more is taken back",
    "a route that the kernel has still stays when its protocol has a newer one",
    "nothing is taken back from clients that have nothing",
    "at rest the clients have what the kernel forwards by",
    "the same where a refusal drops the route before",
):
    TestZebraRedistStep.okfail(case)

TestZebraRedistStep.exit_cleanly()
