#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf that boots, and who sets the link to its host up. Left down by the system it comes up
by "no shutdown" in the stored configuration, when zebra holds the port. Set up by the system
the host agrees by LACP before that, and zebra says that this was so and what helps.

The kernel sets the link up when it joins the bond, and frr-hold-link@.service sets it down
behind that, by a script. The script leaves a link alone that zebra has or had.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.mgmt_edit import config, config_loads_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ES_LEAVES,
    ESI,
    LEAVES,
    build,
    clear,
    running,
    start,
    stop,
)
from mh_host_common import bond, host_bond, traffic  # noqa: E402
from mh_leaf_common import (  # noqa: E402
    LONG,
    START,
    entry_mode,
    kill,
    leaf2_elected,
    leaf2_serves,
    off,
    port_is,
    says,
    set_delay,
    set_uplink,
    start_again,
)
from mh_port_down_common import DOWN, link, member, reasons  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODE = "802.3ad"
WARNS = "had a link before it was held"
HOLD_LINK = "/usr/lib/frr/frr-hold-link.sh"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])
    host_bond(MODE)
    set_delay(get_topogen().gears["leaf2"], LONG)


def teardown_module(_mod):
    stop()


@pytest.fixture
def leaf():
    node = running().gears["leaf2"]
    with leaf2_elected():
        for name in ES_LEAVES:
            entry_mode(name, "all-active")
        leaf2_serves()
        yield node


def _hold_link(node, *names, before=""):
    """What the unit runs, with the name as it was written and without its escapes. Its exit
    status and what the journal gets."""
    node.cmd_raises("test -r /etc/frr/daemons || echo bgpd=yes > /etc/frr/daemons")
    given = " ".join("'%s'" % name for name in names or (member(node),))
    status, said, _ = node.net.cmd_status(
        "%s%s %s 2>&1" % (before, HOLD_LINK, given), warn=False
    )
    topotest.logger.info("%s: %s: %s", node.name, status, said)
    return status, said


def _boots(node, left_down):
    kill(node, "zebra", "bgpd")
    set_uplink(node, "down")
    clear(node)
    node.cmd_raises("ip link del %s" % ES_IF)
    node.cmd_raises("ip link add %s type bond miimon 100" % ES_IF)
    bond(node, ES_IF, [member(node)], MODE)
    assert link(node) == (True, 0)
    if left_down:
        status, said = _hold_link(node)
        assert (status, "down until zebra" in said) == (0, True), said
        assert link(node) == (False, 0)
    build(node, "external")
    if not left_down:
        topotest.sleep(
            5, "the host agrees with the bond, as at a start that takes long"
        )
    start_again(node, "zebra", "bgpd")


def _is_back(node):
    set_uplink(node, "up")
    topotest.expect_within(
        lambda: says(node), (False, "in"), 90, "the first routes are in"
    )
    leaf2_serves()


def _warnings(node):
    path = os.path.join(running().logdir, node.name, "zebra.log")
    with open(path, encoding="utf-8", errors="replace") as log:
        return [line for line in log if WARNS in line]


def _stored(node):
    "The lines of the member's block in the stored configuration."
    text = node.cmd_raises("cat /etc/frr/frr.conf").split("yang-config json")[0]
    block = text.partition("interface %s\n" % member(node))[2]
    return [line.strip() for line in block.partition("exit\n")[0].splitlines()]


def test_a_link_that_nobody_sets_up(leaf):
    'zebra sets no link up by itself: "no shutdown" has to be there.'
    assert "no shutdown" not in _stored(leaf)
    _boots(leaf, True)
    topotest.sleep(5, "nobody sets it up")
    assert (link(leaf), reasons(leaf)) == DOWN
    leaf.cmd_raises("ip link set %s up" % member(leaf))
    _is_back(leaf)


def test_no_shutdown_is_stored(leaf):
    """It is no default that a write leaves out, and the next start goes by the file. The link
    comes up held, and the start says nothing of it."""
    config(leaf, "configure terminal\ninterface %s\n no shutdown\n" % member(leaf))
    leaf.vtysh_cmd("write memory")
    assert "no shutdown" in _stored(leaf)
    before = len(_warnings(leaf))
    _boots(leaf, True)
    port_is(leaf, off(MODE, START), 30)
    assert "no shutdown" in _stored(leaf)
    _is_back(leaf)
    assert len(_warnings(leaf)) == before


def test_a_link_that_was_up_before(leaf, record_property):
    """What the host sends until zebra has its configuration is lost, for as long as that
    takes: it is written down only. zebra says it once and names the port and the way out.
    """
    before = len(_warnings(leaf))

    def _event():
        _boots(leaf, False)
        port_is(leaf, off(MODE, START), 30)
        _is_back(leaf)

    lost = traffic(40, _event, ["leaf1"])
    record_property("lost, ms", 2 * lost["broadcast"]["lost"])
    topotest.logger.info("the member was up: %d ms lost", 2 * lost["broadcast"]["lost"])
    said = _warnings(leaf)[before:]
    assert len(said) == 1, said
    for word in (ES_IF, ESI, '"no shutdown"'):
        assert word in said[0], said


def test_a_link_that_zebra_has_is_left_alone(leaf):
    """Somebody starts the unit by hand or an upgrade starts it again: while zebra holds the
    port, while it serves, and while the kernel goes on with it between two zebras.
    """

    def _left_alone(why):
        before = link(leaf)
        status, said = _hold_link(leaf)
        assert (status, why in said) == (0, True), said
        assert link(leaf) == before == (True, 0)

    config(leaf, "configure terminal\ninterface %s\n no shutdown\n" % member(leaf))
    _boots(leaf, True)
    port_is(leaf, off(MODE, START), 30)
    _left_alone("zebra runs")
    port_is(leaf, off(MODE, START), 1)
    _is_back(leaf)

    def _event():
        _left_alone("zebra runs")
        kill(leaf, "zebra")
        _left_alone("%s serves" % ES_IF)
        start_again(leaf, "zebra")

    lost = traffic(20, _event, ["leaf1"])
    assert 2 * lost["broadcast"]["lost"] <= 200, lost
    _is_back(leaf)


def test_a_link_that_joins_no_bond(leaf):
    "The script says so after its time and touches nothing, so that FRR starts."
    leaf.cmd_raises("ip link add lonely type dummy; ip link set lonely up")
    kill(leaf, "zebra")
    began = time.monotonic()
    status, said = _hold_link(leaf, "lonely")
    took = time.monotonic() - began
    start_again(leaf, "zebra")
    assert (status, "not in a bond" in said) == (1, True), said
    assert 29 < took < 35, took
    assert "UP" in leaf.cmd_raises("ip -o link show lonely")
    leaf.cmd_raises("ip link del lonely")
    _is_back(leaf)


@pytest.fixture
def no_zebra(leaf):
    "Devices of their own beside the port, and no zebra that has them."
    kill(leaf, "zebra")
    yield leaf
    leaf.cmd_raises("for dev in own-link one two; do ip link del $dev; done; true")
    start_again(leaf, "zebra")
    _is_back(leaf)


def _joins(node, name, master):
    node.cmd_raises("ip link add %s type bond miimon 100" % master)
    node.cmd_raises(
        "ip link set %s down; ip link set %s master %s" % (name, name, master)
    )
    assert link(node, name)[0]


def test_the_names_that_systemd_gives(no_zebra):
    """ "-" stands for "/" in the name of a unit, and an operator writes it either way: as it is,
    or with the escape. The first name is the one without escapes."""
    leaf = no_zebra
    leaf.cmd_raises("ip link add own-link type dummy")
    _joins(leaf, "own-link", "one")
    for names in (("own/link", "own-link"), ("own-link", "own\\x2dlink")):
        leaf.cmd_raises("ip link set own-link up")
        status, said = _hold_link(leaf, *names)
        assert (status, "own-link is down until" in said) == (0, True), said
        assert not link(leaf, "own-link")[0]


def test_the_bond_is_another_one_meanwhile(no_zebra):
    "A network manager moves the link while the script asks, and that bond served."
    leaf = no_zebra
    leaf.cmd_raises("ip link add own-link type dummy")
    _joins(leaf, "own-link", "one")
    leaf.cmd_raises("ip link add two type bond miimon 100")
    leaf.cmd_raises("ip link property add dev two altname frr-served-1")
    moves = (
        'ip() { command ip "$@"; local was=$?;'
        " if [ \"$*\" = '-o link show dev one' ]; then"
        " command ip link set own-link down; command ip link set own-link nomaster;"
        " command ip link set own-link master two; fi; return $was; };"
        " export -f ip; "
    )
    status, said = _hold_link(leaf, "own-link", before=moves)
    assert (status, "two serves" in said) == (0, True), said
    assert link(leaf, "own-link")[0]


def test_one_time_for_the_bond_and_the_other_scripts(no_zebra):
    "FRR waits for the unit, so what comes late takes nothing on top of its 30 s."
    leaf = no_zebra
    leaf.cmd_raises("ip link add own-link type dummy; ip link add one type bond")
    leaf.cmd_raises(
        "(flock -x 9; sleep 45) 9< /var/run/frr > /dev/null 2>&1 < /dev/null &"
    )
    leaf.cmd_raises(
        "(sleep 25; ip link set own-link master one) > /dev/null 2>&1 < /dev/null &"
    )
    began = time.monotonic()
    status, said = _hold_link(leaf, "own-link")
    took = time.monotonic() - began
    assert (status, "Another script" in said) == (1, True), said
    assert 25 < took < 32, took
    assert link(leaf, "own-link")[0]
    topotest.expect_within(
        lambda: leaf.net.cmd_status("flock -n /var/run/frr true", warn=False)[0],
        0,
        30,
        "the other script has ended",
    )


def test_a_restart_is_no_boot(leaf):
    "The kernel goes on with the port, and the next zebra has nothing to say of it."
    before = len(_warnings(leaf))
    kill(leaf, "zebra")
    start_again(leaf, "zebra")
    _is_back(leaf)
    shown = json.loads(leaf.vtysh_cmd("show evpn json"))
    assert shown.get("startupHold") is False
    assert len(_warnings(leaf)) == before


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
