#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the harness writes about the output of a router's commands.

The whole output is in the router's own log, once. The logs that take the
records of every router (exec.log, the worker's log) hold short ones whole
and say of a long one where it is. No router runs: vtysh is a stand-in.
"""

import logging
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

from lib import topolog
from lib.topogen import TopoRouter
from munet.base import Commander

LONG = 200000


class Gear(TopoRouter):
    "The command half of a router, its commands run here."

    net = None

    # pylint: disable=super-init-not-called
    def __init__(self, name, logfile):
        self.name = name
        self.logger = topolog.get_logger(name, log_level="debug", target=logfile)
        self.net = Commander(name, logger=self.logger)


@pytest.fixture
def logs(tmp_path, monkeypatch):
    "(router, path of its log, path of the log of all) with a vtysh stand-in"
    vtysh = tmp_path / "vtysh"
    vtysh.write_text(
        "#!/bin/sh\n"
        # commands from a file come on the standard input
        'case "$* $([ $# = 0 ] && cat)" in\n'
        "*long*) head -c %d /dev/zero | tr '\\0' x; echo END-OF-OUTPUT ;;\n"
        "*) printf 'one line\\nEND-OF-OUTPUT\\n' ;;\n"
        "esac\n" % LONG
    )
    vtysh.chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (tmp_path, os.environ["PATH"]))

    everything = tmp_path / "exec.log"
    handler = topolog.logstart("command-log", everything)
    root = logging.getLogger()
    level = root.level
    root.setLevel(logging.DEBUG)
    gear = Gear("command-log-r1", str(tmp_path / "r1.log"))
    yield gear, tmp_path / "r1.log", everything
    root.setLevel(level)
    topolog.reset_logger(gear.logger)
    topolog.logfinish("command-log", everything)
    assert handler not in root.handlers


@pytest.mark.parametrize("ask", ["one", "file"])
def test_long_output_is_written_once(logs, ask):
    gear, own, everything = logs
    command = "show long json"
    output = gear.vtysh_cmd(command if ask == "one" else command + "\n" + command)

    assert len(output) > LONG
    text = own.read_text()
    assert text.count("END-OF-OUTPUT") == 1
    assert output.strip() in text

    text = everything.read_text()
    assert "END-OF-OUTPUT" not in text
    assert len(text) < LONG / 10
    assert "the whole text is in %s" % own in text


def test_short_output_is_whole_in_both(logs):
    gear, own, everything = logs
    gear.vtysh_cmd("show short")

    for log in (own, everything):
        assert log.read_text().count("END-OF-OUTPUT") == 1, log
