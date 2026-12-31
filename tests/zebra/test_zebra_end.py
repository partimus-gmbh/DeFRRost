# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestZebraEnd(frrtest.TestMultiOut):
    program = "./test_zebra_end"


# in the order of the program
for retain in ("", ", -r"):
    for devices in ("not closed in time", "closed"):
        for port in ("closed", "open"):
            for signal in ("SIGINT", "SIGTERM"):
                TestZebraEnd.okfail(
                    "%s, a port %s, the devices %s%s" % (signal, port, devices, retain)
                )

TestZebraEnd.onesimple("end.")
