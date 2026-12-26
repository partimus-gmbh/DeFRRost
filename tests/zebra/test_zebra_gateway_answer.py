# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraGatewayAnswer(frrtest.TestMultiOut):
    program = "./test_zebra_gateway_answer"


# The checks in the order the program prints them.
for check in [
    "an answer is what the kernel forwards the address by",
    "every question is answered",
    "a refusal alone makes no answer unknown",
    "fault found: only who is on the group now is told of its members",
    "fault found: a group's members are told before the kernel has them",
    "fault found: a covering route answers for a refused replacement",
    "fault found: a route between that the kernel took is forgotten",
    "fault found: a route that changes its source alone is not told",
    "fault found: a question behind a refused replacement waits",
    "fault found: a route that the kernel lost answers behind a refusal",
]:
    TestZebraGatewayAnswer.okfail(check)
