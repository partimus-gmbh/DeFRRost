# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""The kernel's next hop objects, read by the number a route or a row names."""

import json


def kernel_nexthop(router, number):
    """The next hop or next hop group number of router's kernel, as ip -json
    shows it. A route or a row and what it names take two reads: in between
    zebra can give the route another one and remove this one. None then, so
    that a poll looks again. A route whose next hop stays away never becomes
    what the poll waits for."""
    rc, out, _ = router.net.cmd_status("ip -j nexthop show id %d" % number, warn=False)
    if rc:
        return None
    shown = json.loads(out or "[]")
    return shown[0] if shown else None


def gone(number):
    "What stands for the address or device of a next hop that is not there."
    return "no next hop %d" % number
