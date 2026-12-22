#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The receive buffer of zebra's netlink sockets.

zebra stops when the kernel drops an event for want of buffer space, so the
size zebra asks for without the option -s is a large one. r1 runs zebra
without the option, r2 with a size of its own. The sizes are those of the
sockets as the kernel has them, twice what a process asks for (socket(7)).

What the option takes is asked of the program itself: `-s SIZE -v` ends at
the size when it is refused and with the version when it is taken, and no
daemon starts.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.mgmtd]

DEFAULT = 90000000
OWN = 1048576
# below it zebra says that the size is a small one
RECOMMENDED = 4194304
WARNING = "smaller than recommended value: %d" % RECOMMENDED


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(daemons=["zebra"])
    tgen.gears["r2"].load_frr_config(daemons=[("zebra", "-s %d" % OWN)])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _router(name):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears[name]


def receive_buffers(router):
    """The receive buffer sizes of the bound rtnetlink (0) and generic
    netlink (16) sockets in router's namespace: zebra is its only daemon
    that has any."""
    out = router.cmd_raises("ss -H -O -A netlink -a -p -n -m")
    return [
        int(size)
        for port, size in re.findall(
            r"\s(?:0|16):(-?\d+)\s+\*\s+skmem:\(r\d+,rb(\d+)", out
        )
        if port != "0"
    ]


@pytest.mark.parametrize("name, size", [("r1", DEFAULT), ("r2", OWN)])
def test_socket_size(name, size):
    """Every netlink socket of zebra has the size: the events, zebra's
    requests, the dataplane's and generic netlink."""
    router = _router(name)
    sizes = receive_buffers(router)
    assert len(sizes) >= 4 and set(sizes) == {2 * size}, sizes
    shown = router.vtysh_cmd("show zebra")
    assert re.search(r"Kernel socket buffer size\s+%d\b" % size, shown), shown


def ask(size):
    "Exit status and output of zebra asked for a buffer of size."
    router = _router("r1")
    status, out, err = router.net.cmd_status(
        ["/usr/lib/frr/zebra", "-s", size, "-v"], warn=False
    )
    return status, out + err


@pytest.mark.parametrize(
    "size", ["", "abc", "12x", "1e6", "-1", "2147483648", "99999999999999999999"]
)
def test_refused(size):
    "No number, or one setsockopt() cannot take: zebra says so and ends."
    status, out = ask(size)
    assert status == 1, out
    assert "Invalid netlink receive buffer size: %s" % size in out, out
    assert "version" not in out, out


@pytest.mark.parametrize(
    "size", [0, OWN, RECOMMENDED - 1, RECOMMENDED, DEFAULT, 2147483647]
)
def test_taken(size):
    "Any other size is taken, a small one with a warning."
    status, out = ask(str(size))
    assert status == 0, out
    assert "version" in out, out
    assert (WARNING in out) == (size < RECOMMENDED), out
