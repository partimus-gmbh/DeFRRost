#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Every client of mgmtd that lib/mgmt_edit.py runs (vtysh, fe_client.py) has
a time limit: a client that waits on a mgmtd that is gone fails the test
with a clear message instead of hanging it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import mgmt_edit


class Net:
    def __init__(self, status):
        self.status = status
        self.cmds = []

    def cmd_status(self, cmd, warn=True):
        self.cmds.append(cmd)
        return self.status, "", ""


class Node:
    name = "r1"

    def __init__(self, tmp_path, status=0):
        self.net = Net(status)
        self.gearlogdir = str(tmp_path)


CALLS = {
    "vtysh_lines": lambda n: mgmt_edit.vtysh_lines(n, ["show version"]),
    "native_edit": lambda n: mgmt_edit.native_edit_result(n, "merge", "/x", {"x": 1}),
    "config": lambda n: mgmt_edit.config(n, "configure terminal\n"),
}


@pytest.mark.parametrize("name", sorted(CALLS))
def test_a_client_runs_with_a_time_limit(name, tmp_path):
    node = Node(tmp_path)
    try:
        CALLS[name](node)
    except AssertionError:
        pass
    assert node.net.cmds, name
    for cmd in node.net.cmds:
        assert cmd.startswith("timeout "), cmd


@pytest.mark.parametrize("name", sorted(CALLS))
def test_a_client_past_its_limit_says_so(name, tmp_path):
    node = Node(tmp_path, mgmt_edit.CLIENT_TIMED_OUT)
    with pytest.raises(AssertionError, match="no answer from mgmtd within"):
        CALLS[name](node)
