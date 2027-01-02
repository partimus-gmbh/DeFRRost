# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestSystemRules(frrtest.TestMultiOut):
    program = "./test_system_rules"


CASES = [
    "schema: a tree that sets every node",
    "schema: empty trees",
    "schema: a lifetime with an end and no start, one with a start and no end",
    "schema: a name of 64 characters",
    "schema: a name that starts with a dash",
    "schema: a name with a space",
    "schema: a domain name with two dots in a row",
    "schema: a relative log file",
    "schema: a log file without path",
    "schema: the filtered file is the log file",
    "schema: a filtered file without text",
    "schema: a filter text of 81 characters",
    "schema: 101 filter texts",
    "schema: severity debugging",
    "schema: timestamp precision 7",
    "schema: a message id with an I",
    "schema: a chain name of 64 characters",
    "schema: a chain name with spaces",
    "schema: key id 256",
    "schema: a key without algorithm",
    "schema: a key without key string",
    "schema: algorithm null",
    "schema: an end time and a duration",
    "schema: a duration of 0",
    "schema: a duration without start",
    "schema: an algorithm of OpenSSL in a build without it",
]

CASES += [
    "lifetime: a send lifetime that ends before it starts",
    "lifetime: an accept lifetime that ends before it starts",
    "lifetime: an end before the start in another time zone",
    "lifetime: an end at the second of the start",
    "lifetime: an end time and no start",
    "lifetime: a change of the start alone past the end",
]

for case in CASES:
    TestSystemRules.okfail(case)
