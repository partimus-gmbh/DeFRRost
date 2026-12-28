#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
"shutdown" is configured for an interface that has no device. When the device
comes, the link is set down the first time it is up, be that at once or when
somebody sets it up later, as a hypervisor does with the tap of a guest. After
that who sets it up is not overruled. The next device of the name begins anew,
and so does a new zebra.

r1 runs zebra alone. "late" is shut in its configuration, "free" is not named.
"""

import json
import os
import sys
import time

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import config
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.mgmtd]

AT_ONCE_S = 5
STAYS_S = 2

TAP = "ip tuntap add dev %s mode tap"
VETH = "ip link add %s up type veth peer name far"
MADE = ("late", "free", "other")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def r1(tgen):
    "r1 without a device, and with its first configuration, before and after a test."
    router = tgen.gears["r1"]
    assert router.check_router_running() == ""
    yield router
    for dev in MADE:
        router.run("ip link del %s" % dev)
    config(router, "configure terminal\ninterface late\nshutdown")


def is_up(router, dev):
    "What the kernel says of the link, None without one."
    for link in json.loads(router.cmd_raises("ip -j link show")):
        if link["ifname"] == dev:
            return "UP" in link["flags"]
    return None


def seen(router, dev):
    "zebra has the device as the kernel has it."

    def index():
        shown = router.vtysh_cmd("show interface vrf all json", isjson=True)
        return shown.get(dev, {}).get("index")

    links = json.loads(router.cmd_raises("ip -j link show dev %s" % dev))
    topotest.expect_within(index, links[0]["ifindex"], 20, "zebra knows %s" % dev)


def set_up(router, dev="late"):
    router.cmd_raises("ip link set %s up" % dev)


def goes_down(router, why):
    topotest.expect_within(lambda: is_up(router, "late"), False, AT_ONCE_S, why, 0.1)


def stays(router, dev, up, why):
    "For a while, as far as a test can wait for nothing."
    end = time.monotonic() + STAYS_S
    while time.monotonic() < end:
        assert is_up(router, dev) == up, why
        topotest.sleep(0.2, why)


def is_the_operators(router):
    "The shutdown was written, who sets the link up now is left alone."
    set_up(router)
    stays(router, "late", True, "the shutdown is written again")


def restart(tgen, meanwhile=()):
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    for line in meanwhile:
        tgen.gears["r1"].cmd_raises(line)
    start_router_daemons(tgen, "r1", ["zebra"])


@pytest.mark.parametrize("known", (False, True))
def test_a_tap_is_set_up_after_it_was_made(r1, known):
    """As a hypervisor does it. With known zebra has read the tap before it is up,
    else the two messages come behind each other."""
    r1.cmd_raises(TAP % "late")
    if known:
        seen(r1, "late")
    set_up(r1)
    goes_down(r1, "the tap was set up")
    is_the_operators(r1)


@pytest.mark.parametrize("make", (VETH, "ip link add %s up type dummy"))
def test_a_device_is_made_up(r1, make):
    r1.cmd_raises(make % "late")
    goes_down(r1, "the device came up")
    is_the_operators(r1)


def test_the_next_device_of_the_name(r1):
    "The tap of a guest that is started again is a new one."
    for _ in range(2):
        r1.cmd_raises(TAP % "late")
        set_up(r1)
        goes_down(r1, "a tap was set up")
        is_the_operators(r1)
        r1.cmd_raises("ip link del late")

    # zebra reads the end of the one and the beginning of the next together
    r1.cmd_raises("ip link add late up type dummy")
    goes_down(r1, "a dummy came up")
    set_up(r1)
    r1.cmd_raises("ip link del late && ip link add late up type dummy")
    goes_down(r1, "another came up at once")
    is_the_operators(r1)


@pytest.mark.parametrize("up", (True, False))
def test_a_device_gets_the_name(r1, up):
    "One that is up goes down with its new name, one that is down when it is set up."
    r1.cmd_raises("ip link add other type dummy")
    if up:
        set_up(r1, "other")
    seen(r1, "other")
    r1.cmd_raises("ip link set other name late")
    if not up:
        seen(r1, "late")
        stays(r1, "late", False, "nobody set it up")
        set_up(r1)
    goes_down(r1, "it has the name now")
    is_the_operators(r1)

    # under another name it is another interface, and then it is this one again
    r1.cmd_raises("ip link set late name other")
    seen(r1, "other")
    stays(r1, "other", True, "no shutdown is configured for this name")
    r1.cmd_raises("ip link set other name late")
    goes_down(r1, "it has the name again")


def test_a_new_zebra_in_between(tgen, r1):
    "The tap is made, zebra is another one, the tap is set up."
    r1.cmd_raises(TAP % "late")
    seen(r1, "late")
    restart(tgen)
    seen(r1, "late")
    set_up(r1)
    goes_down(r1, "the tap was set up")
    is_the_operators(r1)


def test_a_device_comes_while_zebra_is_away(tgen, r1):
    restart(tgen, (TAP % "late", "ip link set late up"))
    seen(r1, "late")
    goes_down(r1, "zebra found it up")
    is_the_operators(r1)


@pytest.mark.parametrize("known", (False, True))
def test_the_shutdown_ends_before_the_link_is_up(r1, known):
    "Without the shutdown nothing waits any more, neither before the device nor behind it."
    if known:
        r1.cmd_raises(TAP % "late")
        seen(r1, "late")
    config(r1, "configure terminal\ninterface late\nno shutdown")
    if not known:
        r1.cmd_raises(TAP % "late")
        seen(r1, "late")
    set_up(r1)
    stays(r1, "late", True, "no shutdown is configured")


def test_an_interface_without_a_shutdown(r1):
    "It is left as whoever makes it wants it."
    r1.cmd_raises(TAP % "free")
    seen(r1, "free")
    stays(r1, "free", False, "nobody set it up")
    set_up(r1, "free")
    stays(r1, "free", True, "no shutdown is configured")
