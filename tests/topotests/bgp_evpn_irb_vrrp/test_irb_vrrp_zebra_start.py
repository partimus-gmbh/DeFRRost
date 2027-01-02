#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra starts again on gw2, the backup of a gateway set, after it ended in order
or was killed, with its default protodown reason bit and with another one. The
link messages of the set's devices are recorded from before zebra's end until
long after its start: the devices are held at every moment. When gw1 leaves its
role, gw2's devices come up and nothing of the old reason is left on them.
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
from lib import topotest
from lib.link_watch import LinkWatch, brief, let_go, with_carrier
from lib.topogen import get_topogen
from lib.topolog import logger

from vrrp_common import (
    GATEWAYS,
    ROOT,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    check_held,
    check_master,
    check_role,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    node_dataplane,
    start,
    vrrp_set,
)

# vrrp_common has its directory in the path
from irb_edge_common import vni_map

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROUTER = "/frr-router:router"
DEFAULT_BIT, OTHER_BIT = 7, 9
PRIORITY = {"gw1": 150, "gw2": 100}
DEVS = (VRRP_DEV4, VRRP_DEV6)


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, vrrpd=GATEWAYS)
    expect(check_vteps, tgen, count=60)


def teardown_module(_mod):
    get_topogen().stop_topology()


def priority(node, value):
    edit_ok(
        node,
        "merge",
        ROOT,
        gateway_services(node.name, sets=[vrrp_set({"priority": value})]),
    )


def set_bit(node, bit):
    kernel = {"kernel": {"protodown-reason-bit": bit}}
    edit_ok(node, "merge", ROUTER, {"frr-router:router": kernel})


@pytest.fixture
def backup(bit):
    """gw2 is backup of the set, its devices are held with the reason bit of the
    test. The bit changes while they are up: a hold keeps the bit it began with."""
    tgen = get_topogen()
    gw2 = tgen.gears["gw2"]
    for name in GATEWAYS:
        priority(tgen.gears[name], 1 if name == "gw1" else 200)
    expect(check_role, gw2, "master")
    for dev in DEVS:
        # what a test before left there
        for old in (DEFAULT_BIT, OTHER_BIT):
            gw2.cmd("ip link set %s protodown_reason %d off" % (dev, old))
        gw2.cmd("ip link set %s protodown off" % dev)
    expect(check_master, tgen, "gw2", count=60)
    if bit != DEFAULT_BIT:
        set_bit(gw2, bit)
    for name in GATEWAYS:
        priority(tgen.gears[name], PRIORITY[name])
    expect(check_master, tgen, "gw1", count=60)
    yield tgen, gw2
    if bit != DEFAULT_BIT:
        edit_ok(gw2, "delete", ROUTER + "/kernel/protodown-reason-bit")


def end_zebra(node):
    "zebra ends in order, as an operator stops it."
    zebra = dict(node.net.listDaemons())["zebra"]
    zebra.signal(signal.SIGTERM)
    _, runs = topotest.run_and_expect(zebra.running, False, count=30, wait=1)
    assert runs is False, "%s: zebra still runs" % node.name


def kill_zebra(node):
    node.net.killRouterDaemons(["zebra"])


@pytest.mark.parametrize("bit", [DEFAULT_BIT, OTHER_BIT])
@pytest.mark.parametrize("end", [end_zebra, kill_zebra], ids=["ended", "killed"])
def test_backup_is_held_while_zebra_starts(backup, end, bit):
    "No link message shows a device of gw2 without protodown or with carrier."
    tgen, gw2 = backup
    links = LinkWatch(gw2, *DEVS)
    try:
        first = [r["reasons"] for r in links.records[: len(DEVS)]]
        assert first == [[bit]] * len(DEVS), links.records
        end(gw2)
        begin = time.time()
        error = gw2.net.startRouterDaemons(["zebra"])
        assert error == "", error
        expect(check_master, tgen, "gw1", count=60)
        # what is only decided some time after the start is seen too
        time.sleep(25)
        held = check_held(gw2)
    finally:
        records = links.stop()
    logger.info("from the start of zebra: %s", brief(records, begin))
    assert not let_go(records), brief(records, begin)
    assert not with_carrier(records), brief(records, begin)
    assert held is None, held


@pytest.mark.parametrize("bit", [DEFAULT_BIT, OTHER_BIT])
@pytest.mark.parametrize("end", [end_zebra, kill_zebra], ids=["ended", "killed"])
def test_backup_takes_over_after_zebra_started(backup, end, bit):
    "zebra started again on gw2, gw1 leaves its role: gw2's devices are up."
    tgen, gw2 = backup
    links = LinkWatch(gw2, *DEVS)
    records = links.stop()
    assert [r["reasons"] for r in records] == [[bit]] * len(DEVS), records
    end(gw2)
    error = gw2.net.startRouterDaemons(["zebra"])
    assert error == "", error
    expect(check_master, tgen, "gw1", count=60)
    expect(check_held, gw2)
    priority(tgen.gears["gw1"], 1)
    expect(check_master, tgen, "gw2", count=60)
    records = LinkWatch(gw2, *DEVS).stop()
    assert [r["reasons"] for r in records] == [[], []], records


@pytest.mark.parametrize("bit", [DEFAULT_BIT])
@pytest.mark.parametrize("end", [end_zebra, kill_zebra], ids=["ended", "killed"])
def test_backup_is_held_without_its_bridge_domain(backup, end, bit):
    """The VNI of the bridge domain is on no VLAN when zebra starts, so zebra does not know
    the SVI of the set. The devices are held, and what is sent to their MACs is dropped.
    """
    tgen, gw2 = backup
    links = LinkWatch(gw2, *DEVS)
    try:
        end(gw2)
        begin = time.time()
        vni_map(gw2, VNI, add=False)
        error = gw2.net.startRouterDaemons(["zebra"])
        assert error == "", error
        time.sleep(25)
        held = check_held(gw2)
        vni_map(gw2, VNI)
        expect(check_master, tgen, "gw1", count=60)
        again = check_held(gw2)
    finally:
        records = links.stop()
    logger.info("from the start of zebra: %s", brief(records, begin))
    assert not let_go(records), brief(records, begin)
    assert not with_carrier(records), brief(records, begin)
    assert (held, again) == (None, None)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
