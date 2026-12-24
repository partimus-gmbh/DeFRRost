# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Rows with zebra's marks on the VXLAN device that no table of zebra names, over
a start of zebra: what an earlier zebra left, and what another program wrote.
The start is over 120 s behind it, or at the time that -K names. test_* are the
cases for both forms of the VXLAN device.
"""

from fdb_rows_cases import behind, segments_are_known
from fdb_rows_common import (
    LO,
    expect,
    forget,
    is_gone,
    remote_rows,
    rows_are,
    run,
    speak,
    stays,
    write_static,
)
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons

# the start without -K, and some time for the look behind it
START = 120
LOOK = 30

NO_ROW = {"bridge": [], "device": []}


def foreign(leaf, mac, device):
    "Another program writes both rows of mac to leaf3, with zebra's mark."
    source = " src_vni 100" if device == "vxlan0" else ""
    run(
        leaf,
        "bridge fdb replace %s dev %s dst %s self%s dynamic extern_learn"
        % (mac, device, LO["leaf3"], source),
        "bridge fdb replace %s dev %s vlan 10 master dynamic extern_learn"
        % (mac, device),
    )
    now = rows_are(leaf, mac, 100, device, remote_rows(device, LO["leaf3"]))()
    assert now is None, "the rows of %s are not written: %s" % (mac, now)


def test_wanted_rows_over_a_start(tgen, leaves, device):
    """zebra is killed and starts, bgpd stays. The rows of leaf2's hosts, a
    learned one and a static one, are there all the time."""
    leaf1, leaf2, _ = leaves
    learned, static = "00:00:5e:00:53:41", "00:00:5e:00:53:42"
    speak(leaf2, learned)
    write_static(leaf2, static)
    behind(leaf1, learned, 100, device, leaf2)
    behind(leaf1, static, 100, device, leaf2, static=True)
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    for mac, is_static in ((learned, False), (static, True)):
        wanted = remote_rows(device, LO["leaf2"], is_static)
        stays(rows_are(leaf1, mac, 100, device, wanted), "the rows of %s" % mac, 10)
        behind(leaf1, mac, 100, device, leaf2, static=is_static)
    segments_are_known(leaf1)


def test_a_row_of_another_program(leaves, device):
    """Another program writes rows for a MAC nobody has while zebra runs. They
    go, at the latest when zebra's start is over."""
    leaf1, _, _ = leaves
    mac = "00:00:5e:00:53:43"
    foreign(leaf1, mac, device)
    topotest.expect_within(
        rows_are(leaf1, mac, 100, device, NO_ROW), None, START + LOOK, "the rows go"
    )


def test_rows_of_hosts_that_left_meanwhile(tgen, leaves, device):
    """zebra is killed, two hosts leave leaf2, zebra starts without -K. Nobody
    names their rows any more: they go when the start is over."""
    leaf1, leaf2, _ = leaves
    learned, static = "00:00:5e:00:53:44", "00:00:5e:00:53:45"
    speak(leaf2, learned)
    write_static(leaf2, static)
    behind(leaf1, learned, 100, device, leaf2)
    behind(leaf1, static, 100, device, leaf2, static=True)
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    try:
        forget(leaf2, learned)
        forget(leaf2, static)
        for mac in (learned, static):
            expect(is_gone(leaf2, mac, 100), "leaf2 without %s" % mac)
    finally:
        start_router_daemons(tgen, "leaf1", ["zebra"])
    segments_are_known(leaf1)

    def left():
        "What is left of either host."
        found = [rows_are(leaf1, m, 100, device, NO_ROW)() for m in (learned, static)]
        return [text for text in found if text]

    topotest.expect_within(left, [], START + LOOK, "the rows of both go")


def test_a_row_of_another_program_in_a_graceful_start(tgen, leaves, device):
    """zebra starts with -K, and bgpd is not there. Another program writes rows
    for a MAC nobody has. zebra does not take it for a remote host, and the rows
    go when the start is over."""
    leaf1, _, _ = leaves
    mac = "00:00:5e:00:53:46"
    options = leaf1.net.daemons_options.get("zebra", "")
    kill_router_daemons(tgen, "leaf1", ["zebra", "bgpd"], save_config=False)
    leaf1.net.daemons_options["zebra"] = (options + " -K30").strip()
    try:
        start_router_daemons(tgen, "leaf1", ["zebra"])
        foreign(leaf1, mac, device)
        stays(is_gone(leaf1, mac, 100), "zebra without %s" % mac, 10)
        topotest.expect_within(
            rows_are(leaf1, mac, 100, device, NO_ROW), None, 30 + LOOK, "the rows go"
        )
    finally:
        leaf1.net.daemons_options["zebra"] = options
        start_router_daemons(tgen, "leaf1", ["bgpd"])
    segments_are_known(leaf1)
