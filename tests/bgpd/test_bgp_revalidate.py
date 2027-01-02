# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRevalidate(frrtest.TestMultiOut):
    program = "./test_bgp_revalidate"


for case in [
    "two prefixes given before the event runs",
    "a prefix given after the event ran",
    "prefixes given, the instance ends before the event runs",
]:
    TestBgpRevalidate.okfail(case)
