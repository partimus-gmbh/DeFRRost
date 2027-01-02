#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
ExaBGP 6 as lib/exabgp6_peer.py runs it loses no bytes of the stream to its
read deadline.

On the runner VMs at 32 workers ExaBGP ended its session to a leaf with
"The packet received does not contain a BGP marker", its "header" the
first 19 octets of an UPDATE body. exabgp6_read_cancel.py cancels a read
in the event loop iteration its bytes arrive in, every round, which is
what the deadline of 0.1 s does now and then under load. It runs on
ExaBGP's Python, so the test is skipped where ExaBGP 6 is not installed.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import exabgp6_peer


@pytest.mark.skipif(not exabgp6_peer.installed(), reason="ExaBGP 6 not installed")
def test_read_cancelled_as_bytes_arrive_loses_nothing():
    out = subprocess.run(
        [exabgp6_peer.EXABGP6, os.path.join(CWD, "exabgp6_read_cancel.py")],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    ).stdout
    result = json.loads(out.strip().splitlines()[-1])
    assert (
        result["lost"] == 0
    ), "%d of %d reads cancelled as their bytes arrived lost them, first: %s" % (
        result["lost"],
        result["rounds"],
        result["first_lost"],
    )
    # what a leaf sent: an UPDATE of 63 octets, then a KEEPALIVE
    assert result["first"] == {"messages": [[2, 63], [4, 19]]}
