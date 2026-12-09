# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The vty socket of bgpd as the oracle of what a command answers.

- The first and the repeated `import vrf BLUE` both print nothing. Only
  the result code tells them apart (CMD_SUCCESS, CMD_WARNING), and vtysh
  exits 0 after both. The rows are compared with their recorded table.
- For commands that vtysh forwards to bgpd, the socket client and vtysh
  put bgpd through the same commands in the same modes, get the same
  bytes and leave the same configuration, each from a fresh start. The
  other daemons hear `enable` and `configure terminal` from vtysh and
  nothing from the socket client, which no command of bgpd depends on:
  bgpd enters its configuration mode without mgmtd and without a lock
  (vty_config_enter() in lib/vty.c, the callback is set in mgmtd only).
"""

import os

import pytest
from lib import vty_recorder
from lib.vty_recorder import CMD_SUCCESS, CMD_WARNING, Recorder

# pylint: disable=C0413
from vty_front import CT, D4, DAEMONS, ENTER, R4, fresh_router, marks, received, vtysh

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers and running-config changes of the classic VPN commands"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))
IMPORT_TWICE = [(R4, "import vrf BLUE"), (R4, "import vrf BLUE")]

# Forwarded to bgpd only: accepted, a silent warning, a refusal with a
# text, an accepted command of the default instance and a refusal whose
# text has no final newline.
FORWARDED = [
    (R4, "import vrf BLUE"),
    (R4, "import vrf BLUE"),
    (R4, "rd vpn export 65001:1"),
    (D4, "sid export auto"),
    (D4, "sid vpn export auto"),
]


def test_first_and_repeated_import_vrf_differ_in_the_code_only(request):
    with fresh_router(request) as tgen:
        table = Recorder(tgen.gears["r1"]).table(IMPORT_TWICE)
        logdir = tgen.logdir
    path = os.path.join(CWD, "vty_rows", "import_vrf_twice.json")
    bad = vty_recorder.settle_table(table, path, logdir, vty_recorder.recording())
    assert not bad, "\n".join(bad)
    first, second = table["rows"]
    assert (first["output"], first["code"]) == ("", CMD_SUCCESS), first
    assert (second["output"], second["code"]) == ("", CMD_WARNING), second
    assert first["delta"] and second["delta"] == [], table["rows"]


def state(r1):
    "The running configuration of bgpd, its bytes."
    enable, config = Recorder(r1).run(["enable", "show running-config"])
    assert (enable.code, config.code) == (CMD_SUCCESS, CMD_SUCCESS), (enable, config)
    return config.output


def test_socket_and_vtysh_put_bgpd_through_the_same(request):
    with fresh_router(request) as tgen:
        r1 = tgen.gears["r1"]
        start = marks(tgen)
        through_vtysh = [vtysh(r1, CT + context + [cmd]) for context, cmd in FORWARDED]
        vtysh_heard = {name: received(tgen, name, start[name]) for name in DAEMONS}
        vtysh_state = state(r1)

    with fresh_router(request) as tgen:
        r1 = tgen.gears["r1"]
        assert marks(tgen) == start, "the two starts differ"
        through_socket = [
            Recorder(r1).run(["enable"] + CT + context + [cmd])
            for context, cmd in FORWARDED
        ]
        socket_heard = {name: received(tgen, name, start[name]) for name in DAEMONS}
        socket_state = state(r1)

    assert vtysh_heard["bgpd"] == socket_heard["bgpd"]
    assert len(socket_heard["bgpd"]) == sum(2 + len(c) + 1 for c, _ in FORWARDED)
    for name in DAEMONS[1:]:
        assert vtysh_heard[name] == ENTER * len(FORWARDED), name
        assert socket_heard[name] == [], name

    for (status, out), replies in zip(through_vtysh, through_socket):
        assert all(reply == (b"", CMD_SUCCESS) for reply in replies[:-1]), replies
        assert out.encode("latin-1") == replies[-1].output
        assert status == (0 if replies[-1].code in (CMD_SUCCESS, CMD_WARNING) else 1)
    assert [replies[-1].code for replies in through_socket] == [0, 1, 13, 0, 13]

    assert vtysh_state == socket_state
    assert (
        b"\n  import vrf BLUE\n" in socket_state
        and b"\n  sid export auto\n" in socket_state
    )
