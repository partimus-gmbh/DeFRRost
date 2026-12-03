# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_instance_graceful.c adds to the program.
class TestBgpCfgStoredInstanceGraceful(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


FORMS = [
    "restarting mode set",
    "restarting mode removal",
    "disabled mode set",
    "disabled mode removal",
]

# The two cases of a second message are those of the one setter that looks
# at zebra twice.
INSTANCE = [
    "the mode changes, nothing to tell zebra",
    "the mode changes, zebra takes the message",
    "the mode changes, the message fails",
    "the mode changes, both messages succeed",
    "the mode changes, the second message fails",
    "nothing to do, nothing to tell zebra",
    "nothing to do, zebra takes the message",
    "nothing to do, the message fails",
    "the mode in place is none, nothing to tell zebra",
    "the mode in place is none, zebra takes the message",
    "the mode in place is none, the message fails",
]

PROCESS = [
    "the flag is in place",
    "no instance",
    "both instances change, nothing to tell zebra",
    "the message about the last instance fails",
    "the message about the first instance fails",
    "the last instance has nothing to do",
    "the mode of the last instance is none",
]

for form in FORMS:
    for case in INSTANCE:
        if "both messages" in case or "second message" in case:
            if form != FORMS[1]:
                continue
        TestBgpCfgStoredInstanceGraceful.okfail("%s of an instance: %s" % (form, case))

for form in FORMS:
    for case in PROCESS:
        TestBgpCfgStoredInstanceGraceful.okfail("%s of the process: %s" % (form, case))
