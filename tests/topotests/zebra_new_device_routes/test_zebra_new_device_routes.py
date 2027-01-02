#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A route over a device that is not there, or not in the VRF of the route. When a
device with that number comes to be there, the route goes over it, also when the
first word of it says that it is up, it has no address and nothing else happens.

zebra is to do that by itself: with staticd held the route is sent once, before
the device goes. With staticd running it is sent again.

A device that is held protodown is none to go over, also when the kernel says
that it is up and has a carrier. Linux 7.0 and 7.1 give a macvlan that is held the
carrier of its lower device, 7.4 does not: there it has none until the hold ends.
"""

import contextlib
import json
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok, typed_merge
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.staticd]

STATICD_PID = "/var/run/frr/staticd.pid"

# its number, which every device has that comes under the name
DEVICES = {"held0": 4076, "new0": 4077, "kept0": 4078, "moved0": 4079}
# the prefix of the route and its gateway, for the device with the last digit
ROUTES = (
    ("203.0.113.%d/32", "192.0.2.%d"),
    ("2001:db8:7::%d/128", "2001:db8:c::%d"),
)


def build_topo(tgen):
    tgen.add_switch("s0").add_link(tgen.add_router("r1"))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    # no device gets an address by itself
    _run(router, "sysctl -w net.ipv6.conf.default.addr_gen_mode=1")
    _run(router, "ip link add red up type vrf table 100")
    # zebra finds this one held, and with a carrier where the kernel gives it one
    _run(router, "ip link add low0 up type dummy")
    _run(
        router,
        "ip link add held0 index %d link low0 up type macvlan mode bridge"
        % DEVICES["held0"],
    )
    _run(router, "ip link set held0 protodown on")
    _lower_flaps(router)
    router.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture
def r1():
    router = get_topogen().gears["r1"]
    yield router
    for device in ("new0", "kept0", "moved0"):
        router.run("ip link del %s 2> /dev/null || true" % device)


def _run(router, command):
    "What it prints. No command of this file has a reason to take long"
    return router.cmd_raises("timeout 30 " + command)


def _zebra_shows(router, command):
    "zebra alone: vtysh waits for every daemon it talks to, also for a held one"
    return json.loads(_run(router, "vtysh -d zebra -c '%s json'" % command))


def _routes_of(device):
    return [
        (prefix % (DEVICES[device] % 10), gateway % (DEVICES[device] % 10))
        for prefix, gateway in ROUTES
    ]


def _add(router, device, up=True):
    _run(
        router,
        "ip link add %s index %d %s type dummy"
        % (device, DEVICES[device], "up" if up else ""),
    )


def _configure(router, vrf, device):
    routes = [
        {
            "prefix": prefix,
            "gateway-on-interface": [
                {"address": gateway, "interface": device, "onlink": True}
            ],
        }
        for prefix, gateway in _routes_of(device)
    ]
    edits_ok(
        router,
        [typed_merge(router, vrf, {"frr-static:static-routes": {"route": routes}})],
    )


def _kernel(router, vrf, device):
    "The devices that the kernel has the routes go over, None: it has no route"
    found = []
    for prefix, _ in _routes_of(device):
        shown = json.loads(
            _run(
                router,
                "ip %s -j route show %s %s"
                % (
                    "-6" if ":" in prefix else "-4",
                    prefix,
                    "table 100" if vrf == "red" else "",
                ),
            )
        )
        # the next hop of an object stands apart with IPv6
        hops = [hop for route in shown for hop in route.get("nexthops", [route])]
        found.append(hops[0]["dev"] if hops else None)
    return found


def _goes_over(router, vrf, device, there):
    want = [device if there else None] * len(ROUTES)
    topotest.expect_within(
        lambda: _kernel(router, vrf, device),
        want,
        20,
        "the kernel's routes over %s" % device,
    )


def _held(router):
    "Whether held0 has a carrier. It is held protodown and up all the time"
    shown = json.loads(_run(router, "ip -d -j link show held0"))[0]
    assert shown.get("proto_down") and "UP" in shown["flags"]
    return "LOWER_UP" in shown["flags"]


def _lower_flaps(router):
    "Whether held0 has a carrier with that"
    _run(router, "ip link set low0 down")
    _run(router, "ip link set low0 up")
    return _held(router)


def _zebra_is_through(router, number):
    "zebra has done what was asked of it before: it shows an address given now"
    prefix = "10.0.1.%d/32" % number
    _run(router, "ip addr add %s dev lo" % prefix)

    def shown():
        return prefix in _zebra_shows(router, "show ip route")

    topotest.expect_within(shown, True, 20, "%s in zebra" % prefix)


def _has_no_address(router, device):
    shown = json.loads(_run(router, "ip -j addr show dev %s" % device))
    assert [link["addr_info"] for link in shown] == [[]]


@contextlib.contextmanager
def _staticd(router, held):
    "staticd sees nothing of what happens in between, if held"
    if held:
        assert router.signal_locked_pidfile(STATICD_PID, signal.SIGSTOP)
    try:
        yield
    finally:
        if held:
            assert router.signal_locked_pidfile(STATICD_PID, signal.SIGCONT)


@pytest.mark.parametrize("up", (True, False), ids=("up already", "its link comes"))
@pytest.mark.parametrize(
    "device, held",
    (("kept0", True), ("kept0", False), ("new0", False)),
    ids=("configured, sent once", "configured, sent again", "sent again"),
)
def test_a_new_device(r1, device, held, up):
    _add(r1, device)
    _configure(r1, "default", device)
    _goes_over(r1, "default", device, True)
    with _staticd(r1, held):
        _run(r1, "ip link del %s" % device)
        _goes_over(r1, "default", device, False)
        _add(r1, device, up)
        if not up:
            _run(r1, "ip link set %s up" % device)
        _has_no_address(r1, device)
        _goes_over(r1, "default", device, True)
    _run(r1, "ip link del %s" % device)
    _goes_over(r1, "default", device, False)


@pytest.mark.parametrize("held", (True, False), ids=("sent once", "sent again"))
def test_a_device_moves_to_the_vrf(r1, held):
    _add(r1, "moved0")
    _run(r1, "ip link set moved0 master red")
    _configure(r1, "red", "moved0")
    _goes_over(r1, "red", "moved0", True)
    with _staticd(r1, held):
        _run(r1, "ip link set moved0 nomaster")
        _goes_over(r1, "red", "moved0", False)
        _run(r1, "ip link set moved0 master red")
        _has_no_address(r1, "moved0")
        _goes_over(r1, "red", "moved0", True)
    _run(r1, "ip link del moved0")
    _goes_over(r1, "red", "moved0", False)


def test_a_device_is_held_protodown(r1):
    # held anew it has no carrier until its lower device gives it one
    _run(r1, "ip link set held0 protodown off")
    _run(r1, "ip link set held0 protodown on")
    assert not _held(r1)
    _zebra_is_through(r1, 1)
    _configure(r1, "default", "held0")

    def sent():
        return [
            "static"
            in [
                route["protocol"]
                for route in _zebra_shows(
                    r1, "show %s route %s" % ("ipv6" if ":" in prefix else "ip", prefix)
                ).get(prefix, [])
            ]
            for prefix, _ in _routes_of("held0")
        ]

    topotest.expect_within(sent, [True, True], 20, "the static routes in zebra")
    with _staticd(r1, True):
        _goes_over(r1, "default", "held0", False)
        carrier = _lower_flaps(r1)
        logger.info("held0 has %s carrier while it is held", "a" if carrier else "no")
        _zebra_is_through(r1, 2)
        assert _kernel(r1, "default", "held0") == [None, None], "held, its link comes"

        _run(r1, "ip addr add 198.51.100.1/24 dev held0")
        _run(r1, "ip addr add 2001:db8:d::1/64 dev held0 nodad")
        _zebra_is_through(r1, 3)
        _zebra_is_through(r1, 4)
        assert _held(r1) == carrier
        assert _kernel(r1, "default", "held0") == [None, None], "held, with an address"

        _run(r1, "ip link set held0 protodown off")
        _goes_over(r1, "default", "held0", True)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
