# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPathAnswer(frrtest.TestMultiOut):
    program = "./test_bgp_path_answer"


TestBgpPathAnswer.okfail("the function, every combination")
TestBgpPathAnswer.okfail("the world, every order of the events")

# the wrong rules of test_bgp_path_answer.c, each found by its statement
WRONG = [
    "an interface's setting asks nobody",
    "it asks only where the next hop has one way",
    "a path that stays selected is not marked",
    "one lost and back in a burst is not marked",
    "an answer that keeps the verdict does not select",
    "a kept route goes without its BGP-LS prefix",
    "a kept route goes without its export",
    "a kept route stays, not valid",
    "the export does not follow the metric",
    "the export does not follow the ways",
    "the import maps are not asked",
    "they are asked for valid imports alone",
    "a route that waits for its reap is judged",
    "a route that waits for its clearing is judged",
    "a route that comes back is not marked",
    "a new verdict is not exported",
    "another import map asks nobody",
    "an answer with other ways alone is no change",
    "an answer with another metric alone is no change",
    "a next hop is back with its metric, which is no change",
]

for rule in WRONG:
    TestBgpPathAnswer.okfail(rule)
