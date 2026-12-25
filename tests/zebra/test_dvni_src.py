# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestDvniSrc(frrtest.TestMultiOut):
    program = "./test_dvni_src"


# in the order test_dvni_src.c runs them
for local in (
    "no device",
    "a device without a local address",
    "an IPv4 local address",
    "an IPv6 local address",
):
    for remote in ("an IPv4 VTEP", "an IPv6 VTEP", "a mapped IPv4 VTEP"):
        TestDvniSrc.okfail("{}, {}".format(local, remote))
