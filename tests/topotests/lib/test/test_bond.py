#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for lib/bond.py: the member is chosen once the bond takes it as up.

No topology: the node is a stand-in that refuses what the kernel refuses.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bond


class Host:
    "A host whose bond takes the member as up at the look of that number."

    name = "h1"

    def __init__(self, up_at):
        self.up_at = up_at
        self.looks = 0
        self.active = None

    def cmd_raises(self, command):
        if command == "ip -d -j link show dev m1":
            self.looks += 1
            data = {"mii_status": "UP" if self.looks >= self.up_at else "DOWN"}
            return json.dumps([{"linkinfo": {"info_slave_data": data}}])
        assert command == "ip link set bond0 type bond active_slave m1", command
        assert self.looks >= self.up_at, "Error: invalid option value."
        self.active = "m1"
        return ""


@pytest.mark.parametrize("up_at", [1, 4])
def test_the_member_is_chosen_when_the_bond_takes_it_as_up(up_at):
    host = Host(up_at)
    bond.send_on(host, "bond0", "m1")
    assert host.active == "m1" and host.looks == up_at


def test_a_member_that_stays_down_is_named():
    host = Host(10**6)
    with pytest.raises(AssertionError, match="h1: bond0 takes m1 as up"):
        bond.send_on(host, "bond0", "m1", limit=0.2)
    assert host.active is None


def test_a_link_of_no_bond_is_not_up():
    class Alone(Host):
        def cmd_raises(self, command):
            return json.dumps([{"ifname": "m1"}])

    assert not bond.member_is_up(Alone(1), "m1")
