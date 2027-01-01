#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two test processes that each have a VRF "blue" and use "ip vrf exec blue" at
the same time. Needs root and iproute2, and no FRR.
"""

import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.own_cgroup import own_cgroup

ROUNDS = 300
ADDRESS = {"ipv4": "10.100.1.1", "ipv6": "2001:db8:1::1"}

# a test process: argv is the shell script and its arguments
PROCESS = """
import subprocess, sys
sys.path.insert(0, %r)
from lib.own_cgroup import own_cgroup
with own_cgroup() as path:
    print(path, flush=True)
    subprocess.run(["unshare", "-n", "bash", "-ec"] + sys.argv[1:], check=True)
""" % os.path.join(
    CWD, "../../"
)

# $1: how many links are in front of the VRF, so that its ifindex differs.
# $2: the address
SCRIPT = (
    """
ip link set lo up
for i in $(seq $1); do ip link add pad$i type dummy; done
ip link add blue type vrf table 1002
ip link set blue up
ip link add lan type dummy
ip link set lan master blue
ip link set lan up
ip addr add 10.100.1.1/24 dev lan
ip addr add 2001:db8:1::1/64 dev lan nodad
for i in $(seq %d); do
    ip vrf exec blue ping -c 1 -W 1 -I $2 $2 2>&1 | grep -E "received|ping:"
done
"""
    % ROUNDS
)


def _start(pads, address):
    return subprocess.Popen(
        [sys.executable, "-c", PROCESS, SCRIPT, "node", str(pads), address],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )


@pytest.mark.parametrize("address", ADDRESS.values(), ids=ADDRESS)
def test_two_suites_with_one_vrf_name(address):
    processes = [_start(pads, address) for pads in (0, 3)]
    paths = []
    for process in processes:
        out = process.communicate()[0]
        path, *answers = out.splitlines()
        assert process.returncode == 0 and len(answers) == ROUNDS, out[-800:]
        bad = [line for line in answers if " 1 received" not in line]
        assert not bad, "%d of %d: %s" % (len(bad), ROUNDS, sorted(set(bad)))
        paths.append(path)
    assert paths[0] != paths[1]
    assert not [path for path in paths if os.path.exists(path)], "left behind"


def test_this_process_has_one():
    with open("/proc/self/cgroup", encoding="ascii") as f:
        assert "/topotest-%d\n" % os.getpid() in f.read()


def test_back_where_it_was():
    def now():
        with open("/proc/self/cgroup", encoding="ascii") as f:
            return f.read()

    before = now()
    with own_cgroup() as path:
        assert path and now() != before
    assert now() == before and not os.path.exists(path)
