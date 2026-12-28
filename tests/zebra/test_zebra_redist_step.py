# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRedistStep(frrtest.TestMultiOut):
    program = "./test_zebra_redist_step"


for case in (
    "a route is given when the kernel took it and never else",
    "a refusal gives the route that the kernel took in between",
    "nothing is taken back from clients that have nothing",
    "nothing is taken back while an answer is to come",
    "without an answer to come only the installed route stays",
    "a refusal leaves the route that the kernel and its protocol have",
    "at rest the clients have what the kernel forwards by",
    "the same where a refusal drops the route before",
):
    TestZebraRedistStep.okfail(case)

TestZebraRedistStep.exit_cleanly()
