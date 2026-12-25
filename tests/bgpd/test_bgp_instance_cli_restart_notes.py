# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cli_restart_notes.c adds to the program.
class TestBgpInstanceCliRestartNotes(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"


# The cases in the order the program prints them.
STARTS = ["all clear", "all set"]

LLGR = "bgp long-lived-graceful-restart stale-time"
MED = "bgp bestpath med"
BANDWIDTH = "bgp bestpath bandwidth"
CONDADV = "bgp conditional-advertisement timer"
DEF_ORIGINATE = "bgp default-originate timer"
MESSAGE = "bgp shutdown message"

COMMANDS = [
    # a capability message to every peer
    "bgp graceful-restart notification",
    "no bgp graceful-restart notification",
    LLGR + " 20",
    LLGR + " 16777215",
    "no " + LLGR,
    "no " + LLGR + " 99",
    # flags, then the best path run or the import check
    "bgp bestpath aigp",
    "no bgp bestpath aigp",
    "bgp bestpath use-imported-attributes",
    "no bgp bestpath use-imported-attributes",
    "bgp bestpath prefer-mpls-over-srv6",
    "no bgp bestpath prefer-mpls-over-srv6",
    MED + " confed",
    MED + " missing-as-worst",
    MED + " confed missing-as-worst",
    MED + " missing-as-worst confed",
    "no " + MED + " confed",
    "no " + MED + " missing-as-worst",
    "no " + MED + " confed missing-as-worst",
    "no " + MED + " missing-as-worst confed",
    "bgp network import-check",
    "no bgp network import-check",
    # the tables announced to zebra
    BANDWIDTH + " ignore",
    BANDWIDTH + " skip-missing",
    BANDWIDTH + " default-weight-for-missing",
    "no " + BANDWIDTH,
    "no " + BANDWIDTH + " ignore",
    "no " + BANDWIDTH + " default-weight-for-missing",
    # the period of the conditional advertisement
    CONDADV + " 100",
    CONDADV + " 60",
    CONDADV + " 240",
    "no " + CONDADV + " 100",
    "no " + CONDADV + " 30",
    # the timer of default-originate
    DEF_ORIGINATE + " 20",
    DEF_ORIGINATE + " 0",
    DEF_ORIGINATE + " 65535",
    "no " + DEF_ORIGINATE + " 20",
    "no " + DEF_ORIGINATE + " 10",
]

MESSAGES = [
    "three words",
    "255 bytes",
]

# Every command runs in the default instance and in the one of a VRF.
for instance in ["", ", vrf RED"]:
    for command in COMMANDS:
        for start in STARTS:
            TestBgpInstanceCliRestartNotes.okfail(
                "%s%s, %s" % (command, instance, start)
            )
    for start in STARTS:
        for message in MESSAGES:
            TestBgpInstanceCliRestartNotes.okfail(
                "%s, %s%s, %s" % (MESSAGE, message, instance, start)
            )

TestBgpInstanceCliRestartNotes.okfail(
    "no %s 100, peers wait, the default period" % CONDADV
)
