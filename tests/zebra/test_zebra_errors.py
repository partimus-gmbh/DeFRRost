# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraErrors(frrtest.TestMultiOut):
    program = "./test_zebra_errors"


# the codes of test_zebra_errors.c, in the order it checks them
CODES = [
    "EC_ZEBRA_LM_RESPONSE",
    "EC_ZEBRA_NETLINK_NOT_AVAILABLE",
    "EC_ZEBRA_TM_EXHAUSTED_IDS",
    "EC_ZEBRA_PTM_PID_CLIENT_MISMATCH",
    "EC_ZEBRA_IFLIST_FAILED",
    "EC_ZEBRA_CLIENT_IO_ERROR",
    "EC_ZEBRA_SRV6M_UNRELEASED_LOCATOR_CHUNK",
    "EC_ZEBRA_EVPN_IMMUTABLE_CONFLICT",
]

for code in CODES:
    TestZebraErrors.okfail("%s keeps its number" % code)
