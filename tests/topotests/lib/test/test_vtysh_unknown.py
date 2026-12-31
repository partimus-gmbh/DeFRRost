#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for TopoRouter.vtysh_cmd() and vtysh_multicmd(): a command that vtysh
does not know fails the test that sends it.

No topology: the methods run on a stand-in whose vtysh prints a given reply.
"""

import logging
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.topogen import TopoRouter

LINES = "configure terminal\nlog timestamp precision 3\nend"
UNKNOWN = "% Unknown command: log timestamp precision 3"


class Router:
    "The part of TopoRouter that the two methods use: vtysh prints reply."

    name = "r1"
    logger = logging.getLogger("test")
    vtysh_cmd = TopoRouter.vtysh_cmd
    vtysh_multicmd = TopoRouter.vtysh_multicmd

    def __init__(self, reply):
        self.reply = reply

    def run(self, _):
        return self.reply

    cmd_raises = run


@pytest.mark.parametrize("raises", [False, True])
@pytest.mark.parametrize(
    "line",
    [
        UNKNOWN,
        "% [ZEBRA] Unknown command: log timestamp precision 3",
        "% Ambiguous command: l t",
        "% Command incomplete: log",
        "% There is no matched command.",
        "line 2: % Unknown command[4]: log timestamp precision 3",
    ],
)
def test_an_unknown_line_fails_and_is_named(line, raises):
    router = Router(
        "r1# configure terminal\nr1(config)# x\n%s\nr1(config)# end\n" % line
    )
    with pytest.raises(AssertionError) as error:
        router.vtysh_cmd(LINES, raises=raises)
    assert "r1: " + line in str(error.value)


def test_each_unknown_line_is_named():
    with pytest.raises(AssertionError) as error:
        Router(UNKNOWN + "\n% Command incomplete: log\n").vtysh_multicmd(LINES)
    assert UNKNOWN + "; % Command incomplete: log" in str(error.value)


def test_a_single_command():
    with pytest.raises(AssertionError, match="Unknown command: debug none"):
        Router("% Unknown command: debug none\n").vtysh_cmd("debug none")


@pytest.mark.parametrize("command", ["show none", "do show none", "  show none"])
def test_a_show_command_is_read_by_the_caller(command):
    reply = "% Unknown command: show none\n"
    assert Router(reply).vtysh_cmd(command) == reply


@pytest.mark.parametrize("command", [LINES, "sharp none"])
def test_the_caller_looks_itself(command):
    reply = UNKNOWN + "\n"
    assert Router(reply).vtysh_cmd(command, may_be_unknown=True) == reply


@pytest.mark.parametrize(
    "reply",
    [
        "",
        "r1(config)# exit\n",
        "% Configuration applied with notes:\n",
        "10 % Unknown command\n",
        "bgpd is not running\n",
    ],
)
def test_other_answers_do_not_fail(reply):
    assert Router(reply).vtysh_cmd(LINES) == reply
    assert Router(reply).vtysh_cmd("clear log") == reply
