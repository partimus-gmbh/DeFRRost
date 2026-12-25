# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Broadcast of a segment while a leaf of it waits: zebra and bgpd of the leaf
restarted gracefully, and the spine's End-of-RIB comes late. Until then bgpd
has none of the routes that make another leaf a next hop.

A frame that a host of the segment sent through leaf2 does not come back to it
through leaf1, and a host elsewhere reaches the segment once, not once through
each leaf: before the restart, in the wait and behind it. leaf1 waits in both cases,
the one leaf with a single VXLAN device: zebra has no filters for a segment with
a device per VNI.
"""

import json
import os
import time

import pytest
from lib import evpn_state, topotest
from lib.mgmt_edit import config, edit_ok
from lib.topolog import logger

from . import compare, events
from .fabric import CWD, SEGMENT, SINGLE, VID, host_mac
from .test_bgp_evpn_random_events import (  # noqa: F401
    SPINE_BGP,
    WINDOW,
    base,
    fabric,
    waits_end,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]


@pytest.fixture(scope="module", autouse=True)
def spine_started(fabric):  # noqa: F811
    """The spine says no more in an OPEN that it has just started itself, which it
    does for its restart time: bgpd waits for no End-of-RIB of a neighbor that says so.
    """
    spine = fabric.gears["spine"]
    log = os.path.join(spine.gearlogdir, "bgpd.log")

    def _ended():
        text = "VRF default: Startup timer expired"
        return spine.cmd("grep -c '%s' %s" % (text, log)).strip()

    window = {"admin-state": "disable", "graceful-restart": {"restart-time": 5}}
    spine.vtysh_cmd("debug bgp graceful-restart")
    edit_ok(spine, "merge", SPINE_BGP, {"frr-bgp:bgp": window})
    before = _ended()
    edit_ok(spine, "remove", SPINE_BGP + "/admin-state")
    topotest.expect_within(
        lambda: _ended() != before, True, 15, "the spine's start ends"
    )
    edit_ok(spine, "remove", SPINE_BGP + "/graceful-restart/restart-time")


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
    if "bgpd" in daemons:
        assert compare.waiting(fab.leaves[leaf]), "%s of %s: bgpd does not wait" % (
            daemons,
            leaf,
        )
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


def prefer(fab, leaf, preference):
    "The preference of leaf in the election of the segment, and its role then."
    command = "configure terminal\ninterface %s\nevpn mh es-df-pref %d\n"
    config(fab.gears[leaf], command % (SEGMENT, preference))


def is_df(fab, leaf):
    entry = evpn_state.show(fab.leaves[leaf], "show evpn es detail json")[0]
    return "nonDF" not in entry["flags"]


@pytest.fixture
def leaf2_forwards(fabric):  # noqa: F811
    "The other leaf of the segment is the DF."
    prefer(fabric, "leaf2", 40000)
    topotest.expect_within(
        lambda: (is_df(fabric, SINGLE), is_df(fabric, "leaf2")),
        (False, True),
        15,
        "leaf2 is the DF",
    )
    yield fabric
    prefer(fabric, "leaf2", 32767)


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
def test_segment_hears_once(leaf2_forwards, daemons):
    """Host 2 at leaf3 sends, leaf1 is not the DF and waits for 75 s: longer than
    zebra keeps the filters of its former life without a word of bgpd."""
    parts = counted(leaf2_forwards, SINGLE, daemons, 75, 2, "a3", ["m1", "m2"])
    assert not wrong(parts, 1), "more than once: %s" % wrong(parts, 1)
