#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A VRF device goes in the first moments of zebra, when zebra has read the kernel
and did not work off all it read. zebra lets its clients in when it is done with
that, whichever VRF is gone by then.

The kernel has many routes, so zebra's queue is long after its start, and the
test holds the queue from the first moment zebra listens to a command until
zebra has seen the end of the VRF.

r1 runs mgmtd, zebra, staticd and sharpd, the VRF devices are its own.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen
from lib.vrf_contradiction import each_ends_once, log_sizes, start_new

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

pytestmark = [pytest.mark.mgmtd, pytest.mark.sharpd]

TABLE = {"red": 1010, "blue": 1020}
ROUTES = 100000
# the daemons with a session to zebra
CLIENTS = ["sharpd", "staticd"]

# asks again until zebra takes the command
HOLD = """for i in $(seq 1000); do
    vtysh -d zebra -c 'zebra test metaq disable' && exit 0
done 2> /dev/null
exit 1"""


def vrf_comes(r1, name):
    r1.cmd_raises("ip link add %s type vrf table %d" % (name, TABLE[name]))
    r1.cmd_raises("ip link set %s up" % name)
    r1.cmd_raises("ip route replace blackhole 198.51.100.0/24 table %d" % TABLE[name])


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises(
        'seq 0 %d | awk \'{printf "route add blackhole 100.%%d.%%d.%%d/32\\n",'
        " 64 + $1 / 65536, $1 / 256 %% 256, $1 %% 256}' | ip -batch -" % (ROUTES - 1)
    )
    for name in TABLE:
        vrf_comes(r1, name)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "sharpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def zebra_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def expect(func, want, what):
    _, got = topotest.run_and_expect(func, want, count=120, wait=0.5)
    assert got == want, what


def client_is_in(r1):
    "sharpd has a session with zebra"
    return "sharp" in json.loads(r1.vtysh_cmd("show zebra client json"))


def start_waits(r1):
    "zebra has read the kernel, and its word on that waits in the queue"
    queue = json.loads(r1.vtysh_cmd("show zebra metaq json"))
    return [q["Current"] for q in queue["subqueues"] if q["SubQ"] == "Finished Startup"]


def vrfs(r1):
    "The VRFs zebra has"
    return json.loads(r1.vtysh_cmd("show vrf json"))


def restart_with_the_queue_held(tgen):
    r1 = tgen.gears["r1"]
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    hold = r1.popen(HOLD)
    start_router_daemons(tgen, "r1", ["zebra"])
    assert hold.wait(timeout=60) == 0, "zebra takes the command that holds its queue"
    expect(lambda: start_waits(r1), [1], "zebra read the kernel, the queue is held")
    return r1


def let_the_queue_go(r1):
    r1.vtysh_cmd("no zebra test metaq disable")
    expect(lambda: client_is_in(r1), True, "zebra lets sharpd in after its start")


def test_no_vrf_ends(tgen):
    r1 = tgen.gears["r1"]
    expect(lambda: client_is_in(r1), True, "zebra has sharpd as a client")
    let_the_queue_go(restart_with_the_queue_held(tgen))


def test_a_vrf_ends(tgen):
    r1 = restart_with_the_queue_held(tgen)
    r1.cmd_raises("ip link del blue")
    expect(lambda: "blue" in vrfs(r1), False, "zebra saw the end of blue")
    let_the_queue_go(r1)


def test_a_vrf_gets_a_new_device(tgen):
    """The clients know red by the number of its old device. They end once zebra
    lets them in and tells of the new one, and new ones take their place."""
    r1 = restart_with_the_queue_held(tgen)
    r1.cmd_raises("ip link del red")
    expect(lambda: "red" in vrfs(r1), False, "zebra saw the end of red")
    vrf_comes(r1, "red")
    expect(lambda: "red" in vrfs(r1), True, "zebra has red again")
    sizes = log_sizes(r1, CLIENTS)
    r1.vtysh_cmd("no zebra test metaq disable")
    each_ends_once(r1, CLIENTS, sizes, "red")
    start_new(r1, CLIENTS)
    expect(lambda: client_is_in(r1), True, "zebra lets a new sharpd in")


def test_a_route_of_a_client(tgen):
    "The client that came in is served."
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("sharp install routes 203.0.113.1 nexthop 10.79.9.9 1")
    assert "%" not in out, out
    expect(
        lambda: len(json.loads(r1.cmd_raises("ip -j route show 203.0.113.1"))),
        1,
        "the kernel has the route of sharpd",
    )
