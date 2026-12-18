# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtLoadRun(frrtest.TestMultiOut):
    program = "./test_mgmt_load_run"


# The checks of test_mgmt_load_run.c, in the order the program prints them.
RUN_CHECKS = [
    "every state takes exactly its events, to the state the contract names",
    "an event a state does not wait for changes nothing",
    "the outcome is the load outcome of what the stages reported",
    "one end per request, nothing after it",
    "busy is answered only when admission says busy, the end never is busy",
    "one gate event per ended request, none for busy",
    "every target and op is released exactly once, by the run or the commit",
    "no data effect before PREPARED",
    "direct lines only after acceptance, when asked, once",
    "from the submit on, the sender changes only where the answer goes",
    "the idle bound runs only while the request is open or busy",
    "mgmtd's end ends every request, after admission refused with the target freed",
    "after PREPARED no end is a refusal, mgmtd's end included: the apply ends at once",
    "every end has an answer that encodes and decodes back",
]

for check in RUN_CHECKS:
    TestMgmtLoadRun.okfail("load run, %s: " % check)
TestMgmtLoadRun.okfail(
    "answer, every outcome as the table says, encoded and decoded back: "
)

# The checks of the commit ends, in their order.
COMMIT_CHECKS = [
    "every end of a commit ends the run once, at its last event",
    "the outcome is the load outcome of what the commit recorded",
    "the events before PREPARED, then all of them, end it the same way",
    "mgmtd's end after PREPARED ends the apply at once, the end as the commit recorded it",
    "the answer names the refusers of a refusal and the problems of a commit",
]

for check in COMMIT_CHECKS:
    TestMgmtLoadRun.okfail("commit end, %s: " % check)
TestMgmtLoadRun.okfail("reserved, a do line and a pipe action, nothing else: ")
TestMgmtLoadRun.okfail(
    "line classes, every line in one, a frame exactly when the codec's: "
)

# The checks of the decision of a line of mgmtd's vty, in their order.
LINE_CHECKS = [
    "every cell has one of the actions",
    "a request that waits for its answer runs nothing, in every node",
    "outside the enable node a frame word is an ordinary line",
    "without a request no line ends one, only a begin in the enable node makes one",
    "a chunk or a submit without a request is refused, only in the enable node",
    "with an open request a frame goes to the codec, a blank line leaves it, any other ends it",
    "a line ends at most one request, a refusal and a hold none",
]

for check in LINE_CHECKS:
    TestMgmtLoadRun.okfail("line decision, %s: " % check)
TestMgmtLoadRun.okfail(
    "line cases, each decided as written, its requests ended once or not: "
)

# The checks of the direct lines, in their order.
DIRECT_CHECKS = [
    "every line runs, in its order, until one fails",
    "after a failure only the exit of a block that was entered runs",
    "every block a line entered is left",
]

for check in DIRECT_CHECKS:
    TestMgmtLoadRun.okfail("direct lines, %s: " % check)
TestMgmtLoadRun.okfail("section, the divider and its replace word, nothing else: ")
