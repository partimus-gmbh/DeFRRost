# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtLoad(frrtest.TestMultiOut):
    program = "./test_mgmt_load"


# The checks of test_mgmt_load.c, in the order the program prints them.
LOAD_CHECKS = [
    "the answer as the table says",
    "an input the request did not reach changes nothing",
    "no data effect before the apply decision",
    "candidate equals running after every success",
    "the op's engines are both",
    "a loss after validation is with problems and named",
    "the sender changes only where the answer goes",
    "one gate event per terminal request, none for busy",
    "a history record only when running changed",
    "direct lines only after acceptance and only when asked",
]

GATE_CHECKS = [
    "complete and whole never go back",
    "the timer completes",
    "busy changes nothing",
    "no holder configured before whole",
    "no backend configured before complete",
    "the actions follow the changes",
    "an unknown file is treated as present",
    "every end of a load completes",
    "only a committed replace makes running whole",
    "the file at the start stays",
    "complete comes once",
    "whole only when complete",
    "every waiting backend gets its configuration once",
    "while mgmtd reads its files only the bound completes",
    "the files read count what ended meanwhile",
    "mgmtd's end freezes the gate",
    "a request and a load of a file are one gate",
]

WALKS = [
    "a file's load, then a request",
    "a whole file's load, then a request",
    "a request, then a file's load",
    "a request before mgmtd read its files, then a file's load",
    "both at once: the request busy while the file's load holds",
    "neither before the bound, then both late",
    "neither before the bound, mgmtd still reading, then a late replace",
    "no integrated file: the files read make running whole",
    "mgmtd ends before the end of a load",
]

CASES = [
    "a busy load ends nothing",
    "a dirty candidate is refused before staging",
    "an unchanged replace puts running over the candidate",
    "a backend lost after it validated",
    "a validate timeout is refused",
    "the sender goes after the apply decision",
    "a direct line fails after an unchanged load",
    "a load without its direct lines",
    "a merge with a late backend",
    "an apply acknowledged with an error",
    "a malformed request",
    "a request begun in another workflow",
    "a refused boot load, then a replace",
    "busy, then the timer",
    "no file at the start",
]

for check in LOAD_CHECKS:
    TestMgmtLoad.okfail("load outcome, %s: " % check)
for check in GATE_CHECKS:
    TestMgmtLoad.okfail("startup gate, %s: " % check)
for walk in WALKS:
    TestMgmtLoad.okfail("two paths, %s: " % walk)
TestMgmtLoad.okfail("workflows, one at a time: ")
for case in CASES:
    TestMgmtLoad.okfail("example %s: " % case)
