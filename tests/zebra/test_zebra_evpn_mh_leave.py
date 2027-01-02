# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraEvpnMhLeave(frrtest.TestMultiOut):
    program = "./test_zebra_evpn_mh_leave"


# the checks of the program, in the order it runs them
CASES = [
    "every event in every state",
    "fault: the request is not heard",
    "fault: a request without a stop never ends",
    "fault: a second request has the time of the first",
    "fault: the ports do not hear of the request",
    "fault: the ports do not hear that it is over",
    "fault: the file goes before the ports are told",
    "fault: the file goes though a segment is not given up",
    "fault: the file stays though all is given up",
    "fault: the file comes back while the segments are given up",
    "fault: there is a file, and nobody to take over",
    "fault: zebra ends and leaves the file",
    "fault: a file that was refused counts as written",
    "fault: a file that was refused is not tried again",
    "fault: the end leaves a file that was refused just before",
    "fault: the ports are given back at the end",
    "fault: a request behind the end is heard",
    "fault: nobody looks when the time is over",
    "fault: the file of an earlier zebra is left",
    "fault: the script goes on, and a segment is still given up",
    "fault: a second request leaves what came behind the first one",
]

for case in CASES:
    TestZebraEvpnMhLeave.okfail(case)

TestZebraEvpnMhLeave.exit_cleanly()
