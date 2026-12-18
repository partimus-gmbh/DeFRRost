# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What vtysh does itself, before and after a command reaches a daemon. A
client of bgpd's socket (lib/vty_recorder.py) sees none of it, so these
five stay tests through the vtysh binary. Each starts a router fresh from
the configuration of this suite, as a table of socket rows does.

- vtysh rejects an incomplete command itself: its own text, exit 1, and
  bgpd never receives the line.
- A command of a parent mode: vtysh sends `exit` and then the command, and
  stays in the parent mode, so a command of the left mode is unknown.
- An alias spelling is forwarded as typed and bgpd stores the command.
- The exit status: 1 after a command a daemon failed, 0 after success and
  after a warning, all three without a byte of output.
- A command of several daemons goes to those vtysh selects: the route-map
  entry and a common `set` to bgpd and mgmtd, a `set` of bgpd to bgpd.
"""

import pytest
from lib.vty_recorder import CMD_ERR_INCOMPLETE, Recorder, tree_delta

# pylint: disable=C0413
from vty_front import CT, DAEMONS, R4, RED, fresh_router, marks, received, vtysh

pytestmark = [pytest.mark.bgpd]

AF = ("(config-router-af)#", "address-family ipv4 unicast")
RM9 = "route-map RM9 permit 10"
NOTE = "% Configuration applied with notes:\nNo changes found to be committed!\n"


def heard(tgen, start):
    "What each daemon received since start."
    return {name: received(tgen, name, start[name]) for name in DAEMONS}


def test_vtysh_rejects_an_incomplete_command_itself(request):
    with fresh_router(request) as tgen:
        r1 = tgen.gears["r1"]
        start = marks(tgen)
        before = Recorder(r1).start()
        assert vtysh(r1, CT + R4 + ["rt vpn both"]) == (
            1,
            "% Command incomplete: rt vpn both\n",
        )
        bgpd = heard(tgen, start)["bgpd"]
        assert bgpd[-1] == ("(config-router)#", R4[1]), bgpd
        assert not [line for _, line in bgpd if line.startswith("rt vpn")], bgpd
        assert Recorder(r1).start() == before
        # the daemon's own answer to the same line differs in text and code
        reply = Recorder(r1).run(["enable"] + CT + R4 + ["rt vpn both"])[-1]
        assert reply == (b"% Command incomplete.\n", CMD_ERR_INCOMPLETE), reply


def test_vtysh_walks_up_to_the_parent_mode(request):
    with fresh_router(request) as tgen:
        r1 = tgen.gears["r1"]
        start = marks(tgen)
        before = Recorder(r1).start()
        lines = CT + R4 + ["bgp log-neighbor-changes", "rd vpn export 65001:7"]
        assert vtysh(r1, lines) == (1, "% Unknown command: rd vpn export 65001:7\n")
        bgpd = heard(tgen, start)["bgpd"]
        assert bgpd[-2:] == [
            ("(config-router-af)#", "exit"),
            ("(config-router)#", "bgp log-neighbor-changes"),
        ], bgpd
        assert tree_delta(before, Recorder(r1).start()) == [
            {"at": 16, "removed": [], "added": [[RED, "bgp log-neighbor-changes"]]}
        ]


def test_vtysh_forwards_an_alias_as_typed(request):
    with fresh_router(request) as tgen:
        r1 = tgen.gears["r1"]
        start = marks(tgen)
        before = Recorder(r1).start()
        assert vtysh(r1, CT + R4 + ["route-target vpn export 65001:3"]) == (0, "")
        bgpd = heard(tgen, start)["bgpd"]
        assert bgpd[-1] == ("(config-router-af)#", "route-target vpn export 65001:3")
        assert tree_delta(before, Recorder(r1).start()) == [
            {
                "at": 16,
                "removed": [],
                "added": [
                    [RED, R4[1]],
                    [R4, "rt vpn export 65001:3"],
                    [RED, "exit-address-family"],
                ],
            }
        ]


def test_vtysh_exit_status(request):
    with fresh_router(request) as tgen:
        r1 = tgen.gears["r1"]
        start = marks(tgen)
        # failed in silence (CMD_WARNING_CONFIG_FAILED), accepted, warned
        # in silence (CMD_WARNING): the status tells only the first apart
        assert vtysh(r1, CT + R4 + ["no label vpn export 200"]) == (1, "")
        assert vtysh(r1, CT + R4 + ["import vrf BLUE"]) == (0, "")
        assert vtysh(r1, CT + R4 + ["import vrf BLUE"]) == (0, "")
        bgpd = [line for _, line in heard(tgen, start)["bgpd"]]
        assert bgpd.count("no label vpn export 200") == 1, bgpd
        assert bgpd.count("import vrf BLUE") == 2, bgpd


def test_vtysh_selects_the_daemons_of_a_shared_command(request):
    with fresh_router(request) as tgen:
        r1 = tgen.gears["r1"]
        start = marks(tgen)
        assert vtysh(r1, CT + [RM9, "set metric 5"]) == (0, "")
        # mgmtd answers the entry it already has with a note, bgpd is silent
        assert vtysh(r1, CT + [RM9, "set ipv4 vpn next-hop 10.0.0.1"]) == (0, NOTE)
        got = heard(tgen, start)
        who = {
            line: sorted(
                name for name in DAEMONS if ("(config-route-map)#", line) in got[name]
            )
            for line in ("set metric 5", "set ipv4 vpn next-hop 10.0.0.1")
        }
        assert who == {
            "set metric 5": ["bgpd", "mgmtd"],
            "set ipv4 vpn next-hop 10.0.0.1": ["bgpd"],
        }
        entry = ("(config)#", RM9)
        assert [name for name in DAEMONS if entry in got[name]] == ["bgpd", "mgmtd"]
        assert [got[name].count(entry) for name in ("bgpd", "mgmtd")] == [2, 2]
