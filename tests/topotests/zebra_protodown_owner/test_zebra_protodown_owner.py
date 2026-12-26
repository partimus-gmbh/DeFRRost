#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Who holds a device down when sharpd, which asked for its protodown, is not the
only one, or goes. One router without peers, a macvlan mv0, a dummy device d0
that the kernel does not hold down, and a bond bond0 with the macvlan p1 as port. The link
messages of a device are recorded from before the event to after it.

- zebra starts again and nobody asks for the held macvlan any more: it stays
  down until the operator releases it, with zebra's default reason bit and with
  another one. A held VXLAN device comes up.
- sharpd goes: its hold stays. The next one who lets the device go ends it.
- sharpd holds the port of a bond. The bond gets an Ethernet segment and loses
  it: the port is held at every moment.
- The ports of a segment are held in zebra's startup delay. sharpd asks for the
  bond itself and lets it go: they stay down until the delay is over. zebra is
  killed meanwhile: they are up in the end, with and without a new delay.
- sharpd asks for the dummy device and stops: zebra does not call it down, but
  says that the last hold is not done, until somebody lets the device go.
- sharpd holds the macvlan, which gets another name while it is up: it is held
  as before, also when somebody else releases it, until sharpd lets it go.
- What zebra says of who wants a device down, and of a release that another
  program's reason keeps from the flag.
"""

import json
import os
import signal
import sys
import time

from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn_segment import no_segment_ok, segment_ok
from lib.link_watch import LinkWatch, brief, let_go, with_carrier
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd]

ROUTER = "/frr-router:router"
DEFAULT_BIT, OTHER_BIT = 7, 9
MACVLAN, DUMMY, VXLAN, BOND, PORT = "mv0", "d0", "vx0", "bond0", "p1"
ESI = "03:44:38:39:ff:ff:01:00:00:01"


def setup_module(mod):
    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add link r1-eth0 name %s type macvlan mode bridge" % MACVLAN)
    r1.cmd_raises("ip link add %s type dummy" % DUMMY)
    r1.cmd_raises("ip link add %s type vxlan id 99 dstport 4789" % VXLAN)
    r1.cmd_raises("ip link add %s type bond mode 802.3ad" % BOND)
    # the kernel holds a macvlan or VXLAN device down, a veth or dummy one it does not
    r1.cmd_raises("ip link add p1low type dummy")
    r1.cmd_raises("ip link add link p1low name %s type macvlan mode bridge" % PORT)
    r1.cmd_raises("ip link set %s master %s" % (PORT, BOND))
    for dev in (MACVLAN, DUMMY, VXLAN, BOND, PORT, "p1low"):
        r1.cmd_raises("ip link set %s up" % dev)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), extra_daemons=["sharpd"])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture
def r1():
    "The router, without a hold of sharpd and without a segment."
    node = get_topogen().gears["r1"]
    yield node
    for dev in (MACVLAN, DUMMY, VXLAN, BOND, PORT):
        node.vtysh_cmd("no sharp interface %s protodown" % dev)
        for bit in (DEFAULT_BIT, OTHER_BIT):
            node.cmd("ip link set %s protodown_reason %d off" % (dev, bit))
        node.cmd("ip link set %s protodown off" % dev)


def expect(fn, *args, count=30):
    _, result = topotest.run_and_expect(partial(fn, *args), None, count=count, wait=1)
    assert result is None, result


def protodown(node, dev):
    "(kernel, zebra, zebra's reasons) of the protodown of dev."
    link = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    seen = node.vtysh_cmd("show interface %s json" % dev, isjson=True).get(dev, {})
    return (
        link.get("proto_down", False),
        seen.get("protodown") == "on",
        seen.get("protodownReason"),
    )


def check_down(node, dev, down=True, reason=None):
    got = protodown(node, dev)
    if got[:2] != (down, down) or (reason or "") not in (got[2] or ""):
        return "%s %s: (kernel, zebra, reason) %s, expected protodown %s %s" % (
            node.name,
            dev,
            got,
            down,
            reason or "",
        )
    return None


def ask(node, dev, down=True):
    node.vtysh_cmd("%ssharp interface %s protodown" % ("" if down else "no ", dev))


def set_bit(node, bit):
    kernel = {"kernel": {"protodown-reason-bit": bit}}
    edit_ok(node, "merge", ROUTER, {"frr-router:router": kernel})


def end_daemon(node, daemon):
    "daemon ends in order, as an operator stops it."
    proc = dict(node.net.listDaemons())[daemon]
    proc.signal(signal.SIGTERM)
    _, runs = topotest.run_and_expect(proc.running, False, count=30, wait=1)
    assert runs is False, "%s: %s still runs" % (node.name, daemon)


def kill_daemon(node, daemon):
    node.net.killRouterDaemons([daemon])


def start_daemon(node, daemon):
    error = node.net.startRouterDaemons([daemon])
    assert error == "", "%s: starting %s: %s" % (node.name, daemon, error)


ENDS = pytest.mark.parametrize(
    "end", [end_daemon, kill_daemon], ids=["ended", "killed"]
)


def release(node, dev, bit):
    "The operator takes FRR's reason and the flag off dev."
    node.cmd_raises("ip link set %s protodown_reason %d off protodown off" % (dev, bit))


@pytest.mark.parametrize("bit", [DEFAULT_BIT, OTHER_BIT])
@ENDS
def test_unasked_macvlan_stays_down_after_a_start(r1, end, bit):
    """sharpd holds the macvlan and goes, then zebra starts again. Nobody asks
    for the device: it can be a gateway's, it stays down. The operator
    releases it: it is up for good."""
    if bit != DEFAULT_BIT:
        set_bit(r1, bit)
    try:
        ask(r1, MACVLAN)
        expect(check_down, r1, MACVLAN, True, "sharp")
        links = LinkWatch(r1, MACVLAN)
        try:
            assert links.records[0]["reasons"] == [bit], links.records[0]
            kill_daemon(r1, "sharpd")
            end(r1, "zebra")
            begin = time.time()
            start_daemon(r1, "zebra")
            # what is only decided some time after the start is seen too
            time.sleep(25)
        finally:
            records = links.stop()
            start_daemon(r1, "sharpd")
        logger.info("from the start of zebra: %s", brief(records, begin))
        assert not let_go(records) and not with_carrier(records), brief(records, begin)
        assert check_down(r1, MACVLAN) is None
        release(r1, MACVLAN, bit)
        expect(check_down, r1, MACVLAN, False, count=5)
        time.sleep(5)
        assert check_down(r1, MACVLAN, False) is None
    finally:
        if bit != DEFAULT_BIT:
            edit_ok(r1, "delete", ROUTER + "/kernel/protodown-reason-bit")


def reasons(node, dev, want):
    got = LinkWatch(node, dev).stop()[0]["reasons"]
    return None if got == want else "%s: reasons %s, expected %s" % (dev, got, want)


@ENDS
def test_unasked_other_device_loses_the_reason(r1, end):
    """The same with a device that is no macvlan: no gateway's address is behind
    its hold, the reason an earlier zebra left goes."""
    ask(r1, VXLAN)
    expect(reasons, r1, VXLAN, [DEFAULT_BIT])
    try:
        kill_daemon(r1, "sharpd")
        end(r1, "zebra")
        start_daemon(r1, "zebra")
        expect(reasons, r1, VXLAN, [])
        expect(check_down, r1, VXLAN, False)
    finally:
        start_daemon(r1, "sharpd")


@ENDS
def test_hold_of_sharpd_stays_when_it_goes(r1, end):
    """sharpd holds the macvlan and goes: the device stays down. A new sharpd
    asks for it and lets it go: it is up."""
    ask(r1, MACVLAN)
    expect(check_down, r1, MACVLAN, True, "sharp")
    links = LinkWatch(r1, MACVLAN)
    try:
        end(r1, "sharpd")
        time.sleep(5)
        down = check_down(r1, MACVLAN)
    finally:
        records = links.stop()
        start_daemon(r1, "sharpd")
    assert down is None, down
    assert not let_go(records) and not with_carrier(records), brief(records, 0)
    ask(r1, MACVLAN)
    ask(r1, MACVLAN, False)
    expect(check_down, r1, MACVLAN, False)


def segment(node, add):
    if add:
        segment_ok(node, BOND, ESI)
    else:
        no_segment_ok(node, BOND)


def check_segment(node, there):
    "zebra has an Ethernet segment on the bond, or none."
    out = node.vtysh_cmd("show evpn es json", isjson=True)
    on_bond = [es for es in out if es.get("accessPort") == BOND]
    return None if bool(on_bond) == there else "segments: %s" % out


def startup_delay(node, seconds):
    config(node, "configure terminal\nevpn mh startup-delay %d\n" % seconds)


def test_port_of_a_segment_beside_sharpd(r1):
    """sharpd holds the port of the bond, then the bond gets a segment and loses
    it again: the port is held at every moment, and up when sharpd lets it go."""
    ask(r1, PORT)
    expect(check_down, r1, PORT, True, "sharp")
    links = LinkWatch(r1, PORT)
    try:
        begin = time.time()
        states = {}
        for there in (True, False):
            segment(r1, there)
            expect(check_segment, r1, there)
            time.sleep(3)
            states[there] = check_down(r1, PORT, True, "sharp")
    finally:
        records = links.stop()
        if check_segment(r1, False):
            segment(r1, False)
    logger.info("%s, %s", states, brief(records, begin))
    assert states == {True: None, False: None}, brief(records, begin)
    assert not let_go(records), brief(records, begin)
    ask(r1, PORT, False)
    expect(check_down, r1, PORT, False)


def test_ports_in_the_startup_delay_beside_sharpd(r1):
    """zebra starts and holds the port of the segment for its startup delay.
    sharpd asks for the bond and lets it go meanwhile: the port stays down for
    the delay, and is up after it."""
    segment(r1, True)
    try:
        expect(check_segment, r1, True)
        kill_daemon(r1, "zebra")
        start_daemon(r1, "zebra")
        startup_delay(r1, 20)
        expect(check_segment, r1, True)
        expect(check_down, r1, PORT, True, "startup-delay")
        links = LinkWatch(r1, PORT)
        try:
            begin = time.time()
            ask(r1, BOND)
            time.sleep(2)
            ask(r1, BOND, False)
            time.sleep(3)
            down = check_down(r1, PORT, True, "startup-delay")
        finally:
            records = links.stop()
        logger.info("%s, %s", down, brief(records, begin))
        assert down is None, "%s, %s" % (down, brief(records, begin))
        assert not let_go(records), brief(records, begin)
        expect(check_down, r1, PORT, False, count=40)
    finally:
        segment(r1, False)
        startup_delay(r1, 1)


def wanted(node, dev):
    "What zebra says of who wants dev down or up, None if nobody does."
    seen = node.vtysh_cmd("show interface %s json" % dev, isjson=True).get(dev, {})
    return seen.get("protodownWanted")


def check_wanted(node, dev, by, down, as_wanted, trouble=False):
    got = wanted(node, dev) or {}
    if (
        got.get("wantedBy") != by
        or got.get("wanted") != ("down" if down else "up")
        or got.get("asWanted") != as_wanted
        or got.get("lastLookMsecs", 99999) > 31000
        or bool(got.get("trouble")) != trouble
    ):
        return "%s: %s" % (dev, got)
    return None


def test_show_says_who_wants_what(r1):
    """The macvlan is held for sharpd, and once it let go nobody wants anything
    of it. The dummy device is not held, zebra names the trouble."""
    assert wanted(r1, MACVLAN) is None
    ask(r1, MACVLAN)
    expect(check_wanted, r1, MACVLAN, "sharpd", True, True)
    ask(r1, DUMMY)
    expect(check_wanted, r1, DUMMY, "sharpd", True, False, True)
    expect(check_down, r1, MACVLAN)
    ask(r1, MACVLAN, False)
    expect(check_down, r1, MACVLAN, False)
    expect(lambda: wanted(r1, MACVLAN))


def test_held_device_gets_another_name(r1):
    """sharpd holds the macvlan and it is renamed as it is, up: it is still held
    for sharpd, somebody else's release does not last, and sharpd's own does."""
    name = "mvnew"
    ask(r1, MACVLAN)
    expect(check_wanted, r1, MACVLAN, "sharpd", True, True)
    links = LinkWatch(r1, MACVLAN)
    r1.cmd_raises("ip link set %s name %s" % (MACVLAN, name))
    try:
        expect(check_wanted, r1, name, "sharpd", True, True)
        expect(check_down, r1, name, True, "sharp")
        records = links.stop()
        assert not let_go(records) and not with_carrier(records), brief(records, 0)
        release(r1, name, DEFAULT_BIT)
        expect(check_down, r1, name, True, "sharp")
        ask(r1, name, False)
        expect(check_down, r1, name, False)
        expect(lambda: wanted(r1, name))
    finally:
        links.stop()
        r1.cmd("ip link set %s name %s" % (name, MACVLAN))


def test_release_beside_another_reason(r1):
    """Another program holds the macvlan beside sharpd, which lets it go: FRR's
    reason is off, the device stays down for the other, and that is no trouble."""
    ask(r1, MACVLAN)
    expect(check_down, r1, MACVLAN, True, "sharp")
    r1.cmd_raises("ip link set %s protodown_reason 3 on" % MACVLAN)
    try:
        ask(r1, MACVLAN, False)
        expect(reasons, r1, MACVLAN, [3])
        expect(check_down, r1, MACVLAN, True, "external")
        expect(lambda: wanted(r1, MACVLAN))
    finally:
        r1.cmd("ip link set %s protodown_reason 3 off" % MACVLAN)
        r1.cmd("ip link set %s protodown off" % MACVLAN)


@pytest.mark.parametrize("delay", [5, 0], ids=["held again", "not held"])
def test_ports_of_a_zebra_that_was_killed(r1, delay):
    """zebra is killed while it holds the port of a segment for its startup
    delay. The next one holds it again for a delay, or has none: the port is up
    at the end."""
    segment(r1, True)
    try:
        expect(check_segment, r1, True)
        startup_delay(r1, 60)
        kill_daemon(r1, "zebra")
        start_daemon(r1, "zebra")
        expect(check_down, r1, PORT, True, "startup-delay")
        kill_daemon(r1, "zebra")
        startup_delay(r1, delay)
        start_daemon(r1, "zebra")
        expect(check_segment, r1, True)
        expect(check_down, r1, PORT, False, count=40)
        time.sleep(3)
        assert check_down(r1, PORT, False) is None
        assert reasons(r1, PORT, []) is None
    finally:
        segment(r1, False)
        startup_delay(r1, 1)


@ENDS
def test_device_that_cannot_be_held(r1, end):
    """The kernel does not hold a dummy device down. sharpd asks for it and goes:
    zebra says what the kernel has and that the hold is still to be done. A new
    sharpd lets the device go, and nothing is wanted of it any more."""
    links = LinkWatch(r1, DUMMY)
    try:
        ask(r1, DUMMY)
        time.sleep(3)
        asked = protodown(r1, DUMMY)
        end(r1, "sharpd")
        begin = time.time()
        _, left = topotest.run_and_expect(
            lambda: protodown(r1, DUMMY)[2], None, count=75, wait=1
        )
        after = time.time() - begin
        got = protodown(r1, DUMMY)
        _, owed = topotest.run_and_expect(
            lambda: check_wanted(r1, DUMMY, "nobody any more", True, False, True),
            None,
            count=20,
            wait=1,
        )
    finally:
        records = links.stop()
        start_daemon(r1, "sharpd")
    logger.info("asked: %s, %.0f s after sharpd: %s", asked, after, got)
    assert len(records) == len(let_go(records)), brief(records, begin)
    assert asked[:2] == (False, False), "asked: %s" % (asked,)
    assert left is None and got == (False, False, None), "sharpd is gone: %s" % (got,)
    assert owed is None, "sharpd is gone: %s" % owed
    ask(r1, DUMMY, False)
    expect(lambda: wanted(r1, DUMMY))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
