# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Broadcast of a segment while a leaf of it waits: zebra and bgpd of the leaf
restarted gracefully, and the spine's End-of-RIB comes late. Until then bgpd
names no other leaf of the segment to zebra.

A frame that a host of the segment sent through leaf2 does not come back to it
through leaf1, and a host elsewhere reaches the segment once, not once through
each leaf: before the restart, in the wait and behind it.
"""

import json
import os
import time

import pytest
from lib import topotest
from lib.topolog import logger

from . import events
from .fabric import CWD, VID, host_mac
from .test_bgp_evpn_random_events import (  # noqa: F401
    WINDOW,
    base,
    fabric,
    waits_end,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]


def counted(fab, leaf, daemons, seconds, host, link, links):
    """Restart daemons of leaf with the End-of-RIB held back for seconds, under
    broadcast of host on link: the copies of each frame on links, and the frames
    of each part of the time."""
    base(fab, leaf, WINDOW)
    assert not waits_end(fab, leaf), "the leaf still starts"
    driver = events.Driver(fab.have[leaf], fab)
    node = fab.gears["hosts"]
    output = os.path.join(node.gearlogdir, "broadcast-%d.json" % time.time())
    command = ["python3", os.path.join(CWD, "broadcast.py"), str(seconds + 30), output]
    command += [link, host_mac(host), str(VID[1])] + list(links)
    sender = node.popen(command)
    topotest.sleep(4, "frames before the restart")
    marks = [("before", time.time())]
    driver.play(("hold", True, 0))
    driver.play(("restart", daemons, 1, seconds))
    marks.append(("in the wait", time.time()))
    driver.play(("hold", False, 6))
    marks.append(("as the wait ends", time.time()))
    assert sender.wait() == 0
    assert not fab.crashed()
    with open(output) as text:
        seen = json.load(text)
    copies = [0] * len(seen["sent"])
    for numbers in seen["got"].values():
        for number in numbers:
            copies[number] += 1
    parts = {name: [] for name, _ in marks}
    parts["behind it"] = []
    for when, count in zip(seen["sent"], copies):
        name = next((n for n, end in marks if when < end), "behind it")
        parts[name].append((round(when - seen["sent"][0], 1), count))
    logger.info("broadcast, %s of %s: %s", daemons, leaf, parts)
    return parts


def wrong(parts, most):
    "What of the parts has more copies than most: frames, copies, from and to."
    out = {}
    for name, frames in parts.items():
        more = [(when, count) for when, count in frames if count > most]
        if more:
            out[name] = "%d of %d frames, up to %d copies, from %.1f s to %.1f s" % (
                len(more),
                len(frames),
                max(count for _, count in more),
                more[0][0],
                more[-1][0],
            )
    return out


@pytest.mark.parametrize("daemons", ["bgpd", "zebra", "zebra+bgpd"])
def test_own_broadcast_stays_away(fabric, daemons):  # noqa: F811
    "Host 1 of the segment sends through leaf2, leaf1 waits for 20 s."
    parts = counted(fabric, "leaf1", daemons, 20, 1, "m2", ["m1"])
    assert not wrong(parts, 0), "back at the host that sent: %s" % wrong(parts, 0)


@pytest.mark.parametrize("daemons", ["bgpd", "zebra+bgpd"])
def test_segment_hears_once(fabric, daemons):  # noqa: F811
    """Host 2 at leaf3 sends, leaf2 waits for 75 s: longer than zebra keeps the
    filters of its former life without a word of bgpd."""
    parts = counted(fabric, "leaf2", daemons, 75, 2, "a3", ["m1", "m2"])
    assert not wrong(parts, 1), "more than once: %s" % wrong(parts, 1)
