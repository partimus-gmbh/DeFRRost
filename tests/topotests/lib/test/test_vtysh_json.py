#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for TopoRouter.vtysh_json(), the reader a check that something is
absent relies on: it must answer None wherever the show did not look.

No topology: the method runs on a stand-in that prints a given reply.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.topogen import TopoRouter


class Replies:
    "The part of TopoRouter that vtysh_json() uses: vtysh prints reply."

    name = "r1"

    def __init__(self, reply):
        self.reply = reply

    def vtysh_cmd(self, command, daemon=None):  # pylint: disable=W0613
        return self.reply


def read(reply):
    return TopoRouter.vtysh_json(Replies(reply), "show bgp ipv4 unicast json")


@pytest.mark.parametrize(
    "reply",
    [
        "",
        "\n",
        "% Unknown command: show bgp ipv4 unicast json\n",
        "% bgpd is not running\n",
        "Exiting: failed to connect to any daemons.\n",
        '{"routes": {',
        "[]",
        '"text"',
        "3",
        '{"warning": "No BGP process is configured"}',
        '{"warning": "No such instance", "routes": {}}',
    ],
)
def test_no_answer(reply):
    "Empty output, a refusal, broken JSON, a non-object and a warning are no answer."
    assert read(reply) is None


@pytest.mark.parametrize(
    "reply",
    [
        "{}",
        '{"routes": {}}',
        '{"vrfName": "default", "routes": {"10.0.0.0/24": []}}',
        '{"peers": {"192.0.2.1": {"warning": "x"}}}',
    ],
)
def test_answer(reply):
    "An object without a top-level warning is the answer, nested warnings included."
    assert read(reply) == json.loads(reply)
