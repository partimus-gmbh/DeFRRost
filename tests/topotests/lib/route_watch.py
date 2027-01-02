# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The route changes a node's kernel reports ("ip monitor route"), so that a
test can say a route was never there, or never gone, between two moments.
"""

import os

from lib import topotest
from lib.topogen import get_topogen


class RouteWatch:
    """Every route change of node from now until stop(). A route in a table
    of its own marks the moments: what the kernel reported before a mark is
    in the file once the mark is."""

    MARK_TABLE = 999
    count = 0

    def __init__(self, node):
        RouteWatch.count += 1
        self.node = node
        self.marks = 0
        self.path = os.path.join(
            get_topogen().logdir, "routes-%s-%d.txt" % (node.name, RouteWatch.count)
        )
        with open(self.path, "w", encoding="utf-8") as f:
            self.proc = node.popen(["ip", "-o", "monitor", "route"], stdout=f)
        self._mark()

    def _lines(self):
        with open(self.path, encoding="utf-8") as f:
            return f.read().splitlines()

    def _mark(self):
        "Wait until a change made now shows in the file."

        def marked():
            # another route per try: the first may come before the watch listens
            self.marks += 1
            address = "198.51.100.%d" % self.marks
            route = "blackhole %s/32 table %d" % (address, self.MARK_TABLE)
            self.node.cmd_raises("ip route add " + route)
            self.node.cmd_raises("ip route del " + route)
            if any(address in line.split() for line in self._lines()):
                return None
            return "%s: the change of %s is not reported yet" % (
                self.node.name,
                address,
            )

        _, result = topotest.run_and_expect(marked, None, count=60, wait=0.5)
        assert result is None, result

    def changes(self, *prefixes):
        """The changes of the routes to prefixes so far, in order: one line
        of ip monitor each. An address stands for its host route."""
        self._mark()
        return [l for l in self._lines() if set(prefixes) & set(l.split())]

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
