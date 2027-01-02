# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpProcessQueue(frrtest.TestMultiOut):
    program = "./test_bgp_process_queue"


# The cases in the order the program prints them.
for case in [
    "work discarded gives back the destination and its table",
    "work discarded after the last path frees the destination",
    "work discarded after the RD's table was detached frees both",
    "an end-of-update marker discarded is freed",
    "a destination is queued on the instance that owns its table",
    "the owner ending first takes back the work marked by another",
    "the marking instance ending first leaves the owner's work alone",
]:
    TestBgpProcessQueue.okfail("process queue, %s" % case)
