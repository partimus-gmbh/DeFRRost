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

# the nodes of each side, in the order of the program's tables
SYSTEM_HOST = [
    "name",
    "domain-name",
    "allow-reserved-ranges",
    "allow-reserved-ranges set to its default",
]
HOST_HOST = [
    "hostname",
    "domainname",
    "allow-reserved-ranges",
    "allow-reserved-ranges set to its default",
]
SYSTEM_LOGGING = [
    "stdout",
    "syslog",
    "file",
    "filtered-file",
    "timestamp-precision",
    "record-priority",
    "record-severity",
    "error-category",
    "unique-id",
    "immediate",
    "commands",
    "backtrace",
    "timestamp-precision set to its default",
]
LOGGING_LOGGING = [
    "stdout",
    "syslog",
    "file",
    "filtered-file",
    "filter-text",
    "daemon-file",
    "facility",
    "record-priority",
    "record-severity",
    "timestamp-precision",
    "error-category",
    "unique-id",
    "immediate-mode",
    "uid-backtrace",
    "timestamp-precision set to its default",
]
KEYCHAIN_CHAINS = ["a chain", "a chain without keys"]
IETF_CHAINS = ["a chain", "a chain without keys"]


def pairs(area, one_model, one, two_model, two):
    "The cases of the program's pair_cases()"
    cases = []
    for i in range(len(one) + len(two) - 1):
        a = one[i] if i < len(one) else one[0]
        b = two[0] if i < len(one) else two[i - len(one) + 1]
        cases += [
            "%s: %s's %s alone" % (area, one_model, a),
            "%s: %s's %s alone" % (area, two_model, b),
            "%s: %s's %s and %s's %s in one change"
            % (area, one_model, a, two_model, b),
            "%s: %s's %s, then %s's %s" % (area, one_model, a, two_model, b),
            "%s: %s's %s, then %s's %s" % (area, two_model, b, one_model, a),
            "%s: from %s's %s to %s's %s in one change"
            % (area, one_model, a, two_model, b),
            "%s: from %s's %s to %s's %s in one change"
            % (area, two_model, b, one_model, a),
        ]
    return cases


CASES += pairs("host", "frr-system", SYSTEM_HOST, "frr-host", HOST_HOST)
CASES += pairs("logging", "frr-system", SYSTEM_LOGGING, "frr-logging", LOGGING_LOGGING)
CASES += pairs(
    "key chains", "frr-key-chain", KEYCHAIN_CHAINS, "ietf-key-chain", IETF_CHAINS
)

CASES += [
    "areas: frr-system's host settings beside frr-logging",
    "areas: frr-system's logging beside frr-host",
    "areas: frr-key-chain beside frr-host and frr-logging",
    "not counted: frr-system's containers written empty beside both old models",
    "not counted: frr-key-chain's container written empty beside ietf-key-chain",
    "not counted: the removal of frr-host's last setting beside frr-system",
    "lifetime: a send lifetime that ends before it starts",
    "lifetime: an accept lifetime that ends before it starts",
    "lifetime: an end before the start in another time zone",
    "lifetime: an end at the second of the start",
    "lifetime: an end time and no start",
    "lifetime: a change of the start alone past the end",
]

for case in CASES:
    TestSystemRules.okfail(case)
