#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_vtysh.py
#

"""
test_vtysh.py: Test some basic vtysh commands
"""

import os
import sys
from functools import partial
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# Import topogen and topotest helpers
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd]


def build_topo(tgen):
    "Build function"

    # Create routers
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config(
            daemons=[("zebra", "-s 90000000"), "bgpd"],
        )

    # Initialize all routers.
    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def test_ping_command():
    "Test the vtysh ping command with all the available options"

    tgen = get_topogen()
    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _cmp_ping_output(router, cmd):
        output = router.vtysh_cmd(cmd)
        if "192.168.0.1 ping statistics" in output:
            return None
        else:
            return output

    test_func = partial(
        _cmp_ping_output, r1, "ping 192.168.0.1 source r1-eth0 count 3 dontfragment"
    )
    result, diff = topotest.run_and_expect(test_func, None, count=20, wait=3)

    assert result, "'ping' output mismatch: \n{}".format(diff)


# Shows that vtysh sends to every daemon, or to each that has such an object
ASKED_OF_MANY = [
    "show debugging",
    "show debugging hashtable",
    "show error all",
    "show event cpu",
    "show event poll",
    "show event timers",
    "show ip access-list",
    "show ipv6 access-list json",
    "show ip prefix-list",
    "show ipv6 prefix-list json",
    "show logging",
    "show memory",
    "show memory json",
    "show modules",
    "show route-map",
    "show route-map json",
    "show route-map-unused",
    "show work-queues",
]


def vtysh_answer(args):
    "The exit status and the standard error of vtysh args."
    status, out, err = (
        get_topogen().gears["r1"].net.cmd_status("vtysh " + args, warn=False)
    )
    logger.info("vtysh %s: %s\n%s\n%s", args, status, out, err)
    return status, err.strip()


@pytest.mark.parametrize("command", ASKED_OF_MANY)
def test_command_asked_of_many(command):
    "Every daemon that gets the command knows it: 0, and no error is written."
    if get_topogen().routers_have_failure():
        pytest.skip(get_topogen().errors)
    for scope in ("", "-d bgpd ", "-d zebra "):
        assert vtysh_answer("%s-c '%s'" % (scope, command)) == (0, ""), scope


@pytest.mark.parametrize(
    "args,why",
    [
        # no daemon has it
        ("-c 'show frobnicate'", "% Unknown command: show frobnicate"),
        ("-d bgpd -c 'show frobnicate'", "% Unknown command: show frobnicate"),
        ("-d bgpd -c 'show version' -c 'show r'", "% Ambiguous command: show r"),
        ("-d bgpd -c 'show' -c 'show version'", "% Command incomplete: show"),
        # a module of bgpd has it, this bgpd runs without the module
        (
            "-d bgpd -c 'show rpki prefix-count'",
            "% bgpd does not know the command: show rpki prefix-count",
        ),
        (
            "-c 'show rpki prefix-count'",
            "% bgpd does not know the command: show rpki prefix-count",
        ),
        # another daemon has it
        (
            "-d bgpd -c 'show zebra client summary'",
            "% bgpd does not know the command, it is one of zebra: "
            "show zebra client summary",
        ),
        ("-c 'show ip ospf'", "ospfd is not running"),
        ("-c 'show memory ospfd'", "ospfd is not running"),
    ],
)
def test_command_nobody_ran(args, why):
    "A command that no daemon ran: not 0, and why on standard error."
    if get_topogen().routers_have_failure():
        pytest.skip(get_topogen().errors)
    assert vtysh_answer(args) == (1, why)


def test_command_of_other_daemons():
    "A command of several daemons, staticd is none of them."
    if get_topogen().routers_have_failure():
        pytest.skip(get_topogen().errors)
    status, err = vtysh_answer("-d staticd -c 'show route-map'")
    assert status == 1, err
    assert err.startswith("% staticd does not know the command, it is one of "), err
    assert "zebra" in err and "bgpd" in err, err


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
