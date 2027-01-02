#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A group's device when the one who asked for its protodown goes: vrrpd or zebra
ends, in order or killed, or vrrpd loses the device. The topology is the one of
test_vrrp_group.py. h1 asks for the group's address ten times a second, and the
link messages of the device are recorded from before the event to after it.

- vrrpd ends on the master, with a backup that takes over and without one: its
  device goes down with it, one router answers at a time. vrrpd starts again
  and is master: the device is up.
- vrrpd ends on the backup, the master stays or goes: the device stays down
  until vrrpd is there again.
- zebra starts again on the backup, with its default reason bit and with
  another one: the device is held at every moment, and comes up when the backup
  becomes master.
- The backup becomes master while zebra is away.
- The device moves to another VRF and the group is deleted: the device is left
  down, and the operator's word on it is the last one.
- The device of the backup is renamed while it is down.
"""

import os
import signal
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.link_watch import LinkWatch, brief, let_go, with_carrier
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen
from lib.topolog import logger

from vrrp_group_lib import (
    GatewayWatch,
    VIP,
    backup_held,
    between,
    check_down,
    check_held,
    check_one_answers,
    check_status,
    clear_protodown,
    end_daemon,
    expect,
    fresh_pair,
    group,
    holds,
    kernel_held,
    kill_daemon,
    longest,
    no_group,
    replies,
    router,
    start,
    start_daemon,
    start_group,
    start_zebra_alone,
    summary,
)

pytestmark = [pytest.mark.mgmtd]

ROUTER = "/frr-router:router"
DEFAULT_BIT, OTHER_BIT = 7, 9
ENDS = pytest.mark.parametrize(
    "end", [end_daemon, kill_daemon], ids=["ended", "killed"]
)
BITS = pytest.mark.parametrize("bit", [DEFAULT_BIT, OTHER_BIT])
# a role change is not one moment for both routers
OVERLAP = 0.5


def setup_module(mod):
    start(mod)


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture
def pair():
    return fresh_pair()


def set_bit(node, bit):
    kernel = {"kernel": {"protodown-reason-bit": bit}}
    edit_ok(node, "merge", ROUTER, {"frr-router:router": kernel})


@pytest.fixture
def reason_bit(bit):
    "zebra of r2 uses the reason bit of the test. Unset is the default one."
    r2 = get_topogen().gears["r2"]
    if bit != DEFAULT_BIT:
        set_bit(r2, bit)
    yield bit
    if bit != DEFAULT_BIT:
        edit_ok(r2, "delete", ROUTER + "/kernel/protodown-reason-bit")


@pytest.mark.parametrize("peer", [True, False], ids=["peer", "alone"])
@ENDS
def test_vrrpd_of_the_master_ends(pair, end, peer):
    """r1 is master and its vrrpd goes: no one speaks for its device any more,
    so it is down. r2 takes over, or the gateway is away until vrrpd is back."""
    tgen, r1, r2 = pair
    if peer:
        start_group(tgen)
        expect(check_held, r2, ("vm4",))
    else:
        # nothing holds the device of a router without the group
        r2.cmd_raises("ip link del dev vm4")
        group(r1, "priority 200", "ip %s" % VIP["v4"])
        expect(check_status, r1, "v4", "Master")
    expect(check_down, r1, "vm4", False)
    gateway, links = GatewayWatch(tgen), LinkWatch(r1, "vm4")
    try:
        time.sleep(1)
        gone = time.time()
        try:
            end(r1, "vrrpd")
            if peer:
                expect(check_status, r2, "v4", "Master")
            # longer than an election
            time.sleep(6)
            held = kernel_held(r1, "vm4")
        finally:
            back = time.time()
            start_daemon(r1, "vrrpd")
        expect(check_status, r1, "v4", "Master", count=40)
        time.sleep(2)
    finally:
        rows, records = gateway.stop(), links.stop()
    logger.info("without vrrpd: %s, %s", summary(between(rows, gone, back)), held)
    logger.info("vrrpd is back: %s", summary(between(rows, back)))
    logger.info("vm4: %s", brief(records, gone))
    before = between(rows, 0, gone)
    assert before and all(who == ["r1"] for _, who in before), before
    assert held is None, "vrrpd is gone, %s: %s" % (
        summary(between(rows, gone, back)),
        held,
    )
    assert longest(between(rows, gone, back), 2) <= OVERLAP, summary(rows)
    if peer:
        assert longest(between(rows, gone, back), 0) < 6, summary(rows)
    assert longest(between(rows, back), 2) <= OVERLAP, summary(between(rows, back))
    assert rows[-1][1] == ["r1"], summary(rows)
    assert check_down(r1, "vm4", False) is None


@pytest.mark.parametrize("peer", ["stays", "goes"])
@ENDS
def test_vrrpd_of_the_backup_ends(pair, end, peer):
    """r2 is backup and its vrrpd goes: its device stays down. The master goes
    meanwhile, or stays: r2's device is up when its new vrrpd is master."""
    tgen, r1, r2 = pair
    backup_held(tgen, r2)
    gateway, links = GatewayWatch(tgen), LinkWatch(r2, "vm4")
    try:
        time.sleep(1)
        gone = time.time()
        try:
            end(r2, "vrrpd")
            if peer == "goes":
                no_group(r1)
                expect(check_down, r1, "vm4")
            time.sleep(6)
        finally:
            back = time.time()
            start_daemon(r2, "vrrpd")
        role = "Backup" if peer == "stays" else "Master"
        expect(check_status, r2, "v4", role, count=40)
        time.sleep(2)
        expect(check_down, r2, "vm4", peer == "stays")
    finally:
        rows, records = gateway.stop(), links.stop()
    logger.info("without vrrpd: %s", summary(between(rows, gone, back)))
    logger.info("vrrpd is back: %s", summary(between(rows, back)))
    logger.info("vm4: %s", brief(records, gone))
    watched = [r for r in records if peer == "stays" or r["time"] < back]
    assert not let_go(watched), brief(watched, gone)
    assert not with_carrier(watched), brief(watched, gone)
    assert longest(rows, 2) == 0, summary(rows)
    last = "r1" if peer == "stays" else "r2"
    assert rows[-1][1] == [last], summary(rows)


def restart_zebra(node, end):
    "zebra of node goes and comes: when it went and when it was started."
    gone = time.time()
    end(node, "zebra")
    back = time.time()
    start_daemon(node, "zebra")
    return gone, back


@BITS
@ENDS
def test_backup_is_held_while_zebra_starts(pair, end, bit, reason_bit):
    """zebra starts again on the backup: from before its end until long after
    its start no link message shows the device without protodown or with its
    carrier, and only r1 answers."""
    tgen, _, r2 = pair
    backup_held(tgen, r2)
    gateway, links = GatewayWatch(tgen), LinkWatch(r2, "vm4")
    try:
        assert links.records[0]["reasons"] == [bit], links.records[0]
        gone, back = restart_zebra(r2, end)
        expect(check_status, r2, "v4", "Backup", count=40)
        expect(check_held, r2, ("vm4",))
        # what is only decided some time after the start is seen too
        time.sleep(25)
        held = check_held(r2, ("vm4",))
    finally:
        rows, records = gateway.stop(), links.stop()
    logger.info("zebra started after %.1f s: %s", back - gone, brief(records, back))
    logger.info("gateway: %s", summary(rows))
    assert not let_go(records), "%s, %s" % (brief(records, back), summary(rows))
    assert not with_carrier(records), brief(records, back)
    assert longest(rows, 2) == 0, summary(rows)
    assert held is None, held
    assert records[-1]["reasons"] == [bit], brief(records, back)


@BITS
@ENDS
def test_backup_takes_over_after_zebra_started(pair, end, bit, reason_bit):
    """zebra started again on the backup and holds its device. The master goes:
    the device is up, without a reason, and answers."""
    tgen, r1, r2 = pair
    backup_held(tgen, r2)
    assert LinkWatch(r2, "vm4").stop()[0]["reasons"] == [bit]
    restart_zebra(r2, end)
    expect(check_status, r2, "v4", "Backup", count=40)
    expect(check_held, r2, ("vm4",))
    time.sleep(3)
    no_group(r1)
    expect(check_status, r2, "v4", "Master")
    expect(check_down, r2, "vm4", False, count=10)
    assert LinkWatch(r2, "vm4").stop()[0]["reasons"] == []
    assert check_one_answers(tgen, "v4") is None


@BITS
@ENDS
def test_backup_becomes_master_without_zebra(pair, end, bit, reason_bit):
    """zebra of the backup is away when the master goes. The backup is master,
    and its device is up soon after zebra's start and stays up."""
    tgen, r1, r2 = pair
    backup_held(tgen, r2)
    gateway, links = GatewayWatch(tgen), LinkWatch(r2, "vm4")
    try:
        assert links.records[0]["reasons"] == [bit], links.records[0]
        end(r2, "zebra")
        try:
            no_group(r1)
            expect(check_down, r1, "vm4")
            gone = time.time()
            expect(check_status, r2, "v4", "Master")
        finally:
            back = time.time()
            start_daemon(r2, "zebra")
        expect(check_down, r2, "vm4", False, count=40)
        time.sleep(25)
        state = check_down(r2, "vm4", False) or check_status(r2, "v4", "Master")
    finally:
        rows, records = gateway.stop(), links.stop()
    logger.info("without a master: %s", summary(between(rows, gone, back)))
    logger.info("zebra is back: %s", summary(between(rows, back)))
    logger.info("vm4: %s", brief(records, back))
    assert state is None, "%s: %s" % (state, brief(records, back))
    assert longest(between(rows, back), 0) < 15, summary(between(rows, back))
    assert rows[-1][1] == ["r2"], summary(rows)
    assert records[-1]["reasons"] == [], brief(records, back)


@pytest.mark.parametrize("role", ["master", "backup"])
def test_device_in_a_vrf_when_the_group_goes(pair, role):
    """The device moves to a VRF without its base interface: it is no device of
    the group any more and is down. The group is deleted, the operator clears
    the protodown, another client asks for one and withdraws it: it is up."""
    tgen, r1, r2 = pair
    node = r1 if role == "master" else r2
    start_group(tgen)
    expect(check_down, node, "vm4", role == "backup")
    node.cmd_raises("ip link add red type vrf table 10")
    node.cmd_raises("ip link set red up")
    try:
        node.cmd_raises("ip link set vm4 master red")
        expect(check_status, node, "v4", "Initialize", count=10)
        assert not router(node)["v4"].get("interface"), router(node)["v4"]
        logger.info("answers at h1: %s", replies(tgen.gears["h1"], "v4"))
        expect(check_down, node, "vm4", count=10)
        no_group(node)
        holds(check_down, node, "vm4", seconds=3)
        clear_protodown(node, "vm4")
        expect(check_down, node, "vm4", False)
        holds(check_down, node, "vm4", False, seconds=3)
        node.vtysh_cmd("sharp interface vm4 protodown")
        expect(check_down, node, "vm4")
        node.vtysh_cmd("no sharp interface vm4 protodown")
        expect(check_down, node, "vm4", False, count=10)
    finally:
        node.vtysh_cmd("no sharp interface vm4 protodown")
        node.cmd("ip link del dev red")


def test_device_of_the_backup_renamed(pair):
    """The device of the backup gets another name while it is down: the group
    runs on it, it is held at every moment, and is up when r2 is master."""
    tgen, r1, r2 = pair
    backup_held(tgen, r2)
    gateway, links = GatewayWatch(tgen), LinkWatch(r2, "vm4")
    try:
        begin = time.time()
        r2.cmd_raises("ip link set vm4 down")
        r2.cmd_raises("ip link set vm4 name vm4b")
        r2.cmd_raises("ip link set vm4b up")
        expect(check_status, r2, "v4", "Backup")
        expect(check_held, r2, ("vm4b",))
        time.sleep(5)
        held = check_held(r2, ("vm4b",))
    finally:
        rows, records = gateway.stop(), links.stop()
    logger.info("%s, %s", summary(rows), brief(records, begin))
    assert router(r2)["v4"]["interface"] == "vm4b"
    assert held is None, held
    assert not let_go(records), brief(records, begin)
    assert not with_carrier(records), brief(records, begin)
    assert longest(rows, 2) == 0, summary(rows)
    no_group(r1)
    expect(check_status, r2, "v4", "Master")
    expect(check_down, r2, "vm4b", False, count=10)
    assert check_one_answers(tgen, "v4") is None


def daemon_of(node, daemon):
    return dict(node.net.listDaemons())[daemon]


def test_backup_is_held_while_vrrpd_hangs(pair):
    """zebra starts again while the backup's vrrpd does not run on: nobody asks
    for its device for 40 s, and it stays down without a carrier."""
    tgen, _, r2 = pair
    backup_held(tgen, r2)
    vrrpd, links = daemon_of(r2, "vrrpd"), LinkWatch(r2, "vm4")
    vrrpd.signal(signal.SIGSTOP)
    try:
        kill_daemon(r2, "zebra")
        begin = time.time()
        start_zebra_alone(r2)
        time.sleep(40)
    finally:
        # it can be master for a moment, it has heard nobody for so long
        records = links.stop()
        vrrpd.signal(signal.SIGCONT)
    assert not let_go(records) and not with_carrier(records), brief(records, begin)
    expect(check_status, r2, "v4", "Backup")
    expect(check_held, r2, ("vm4",))


def client_of_zebra(node, name):
    "name is a client of zebra. mgmtd, which can be stopped, is not asked."
    out = node.cmd("vtysh -d zebra -c 'show zebra client summary'")
    return None if name in out else "%s: %s is no client: %s" % (node.name, name, out)


def test_vrrpd_ends_before_zebra_has_its_configuration(pair):
    """zebra starts and waits for mgmtd. The master's vrrpd says its state and
    is killed meanwhile: its device goes down once zebra is ready."""
    tgen, r1, _ = pair
    start_group(tgen)
    expect(check_down, r1, "vm4", False)
    mgmtd = daemon_of(r1, "mgmtd")
    try:
        mgmtd.signal(signal.SIGSTOP)
        try:
            kill_daemon(r1, "zebra")
            start_zebra_alone(r1)
            expect(client_of_zebra, r1, "vrrp")
            # it says its state once zebra told it of its interfaces
            time.sleep(3)
            kill_daemon(r1, "vrrpd")
            time.sleep(1)
        finally:
            mgmtd.signal(signal.SIGCONT)
        expect(check_down, r1, "vm4")
        expect(kernel_held, r1, "vm4")
    finally:
        start_daemon(r1, "vrrpd")


def test_group_deleted_without_zebra(pair):
    """The backup's group is deleted while zebra is away: zebra finds its device
    held and leaves it so. The operator releases it."""
    tgen, _, r2 = pair
    backup_held(tgen, r2)
    end_daemon(r2, "zebra")
    try:
        no_group(r2)
    finally:
        start_daemon(r2, "zebra")
    expect(check_down, r2, "vm4")
    holds(kernel_held, r2, "vm4", seconds=25)
    clear_protodown(r2, "vm4")
    expect(check_down, r2, "vm4", False, count=5)
    holds(check_down, r2, "vm4", False, seconds=5)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
