#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ospfd signs its packets with the key chain KC while KC is deleted and
made again many times in mgmtd. A packet made before a delete is written
after it when it waits in the write queue: its digest must not take a
key that the delete freed.

r1 sends hellos every 50 ms on 16 interfaces and writes one packet per
event (write-multiplier 1), so packets wait in the queue while mgmtd's
changes come in.

    r1 --- s1 ... r1 --- s16
"""

import os

import pytest
from lib.mgmt_edit import _client, vtysh_ok
from lib import topotest
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.mgmtd, pytest.mark.ospfd]

CWD = os.path.dirname(os.path.realpath(__file__))

KEY = """key chain KC
 key 1
  key-string churn-secret
  cryptographic-algorithm hmac-sha-256
 exit
exit
"""
ROUNDS = 8
CHANGES_PER_ROUND = 60


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s%d" % i: ("r1",) for i in range(1, 17)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def mgmtd_config(router, text):
    "Configure mgmtd of router alone with text, from configure terminal on."
    fname = topotest.get_file("configure terminal\n" + text)
    try:
        status, out = _client(router, "vtysh -d mgmtd < %s" % fname)
    finally:
        os.unlink(fname)
    vtysh_ok(router, "configuration of mgmtd", status, out)


def hellos_sent(router):
    "The hellos ospfd sent on all its interfaces."

    def total(node):
        if isinstance(node, dict):
            return sum(
                value if key == "helloOut" else total(value)
                for key, value in node.items()
            )
        return 0

    return total(router.vtysh_cmd("show ip ospf interface traffic json", isjson=True))


def ospfd_pid(router):
    for name, proc in router.net.listDaemons():
        if name == "ospfd":
            return proc.pid
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_hellos(router, more_than):
    sent = hellos_sent(router)
    return None if sent > more_than else "%d hellos sent" % sent


def test_key_chain_churn(tgen):
    """KC deleted and made again in mgmtd while hellos flow: ospfd keeps
    running and sending."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_hellos(r1, 16 * 20) is None
    pid = ospfd_pid(r1)
    assert pid is not None
    for _ in range(ROUNDS):
        before = hellos_sent(r1)
        mgmtd_config(r1, ("no key chain KC\n" + KEY) * CHANGES_PER_ROUND)
        assert ospfd_pid(r1) == pid, "ospfd is gone"
        assert hellos_sent(r1) > before, "no hello sent during the changes"
    assert not tgen.routers_have_failure(), tgen.errors


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
