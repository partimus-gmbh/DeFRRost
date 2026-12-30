#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A stop of all daemons on leaf2 is asked for. It gives up what leaf1 serves too: the host
hears by LACP that it is to use its other link, or by the link itself where that is set or a
port-active segment has no other sign, and bgpd tells the other leaves. What nobody else has goes on,
and so does an all-active port whose host hears nothing of it.
A request without a stop is over after 10 s, and zebra that ends alone gives nothing up.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.common_config import check_router_status, stop_router_daemons  # noqa: E402
from lib.evpn import evpn_zebra_es  # noqa: E402
from lib.evpn_segment import segment_path  # noqa: E402
from lib.mgmt_edit import config_loads_ok, edit_ok  # noqa: E402
from lib.stop_script import ask, file_is, segments_leave  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ES_LEAVES,
    ESI,
    LEAVES,
    converged,
    running,
    start,
    stop,
)
from mh_df_common import role  # noqa: E402
from mh_host_common import told, traffic  # noqa: E402
from mh_leaf_common import (  # noqa: E402
    ADMIN_DOWN,
    LONG,
    MODES,
    ON,
    PREFERENCE,
    START,
    entry_mode,
    host_and_hold,
    kill,
    leaf2_serves,
    off,
    out_of_sync,
    port_is,
    set_delay,
    signs,
    start_again,
)
from mh_port_down_common import OPEN, link  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

ES_MODES = ["all-active", "single-active", "port-active"]
LAN, LAN_MEMBER, LAN_ESI = "lanbond", "lan0", "03:44:38:39:ff:ff:02:00:00:02"
# how long a request lasts that no stop follows
REQUEST = 10
# frames of a kind that a host may miss whose port nothing happens to, one is sent every 2 ms
LOST_ALONE = 25


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])


def teardown_module(_mod):
    stop()


@pytest.fixture(scope="module", params=MODES)
def mode(request):
    host_and_hold(request.param)
    return request.param


@pytest.fixture
def leaf(mode):  # pylint: disable=unused-argument
    "leaf2, and all is as at the begin"
    check_router_status(get_topogen())
    PREFERENCE.update(leaf1=50000)
    for name in ES_LEAVES:
        entry_mode(name, "all-active")
    node = running().gears["leaf2"]
    set_delay(node, LONG)
    port_is(node, ON, 60)
    converged(running())
    return node


def _serves(es_mode):
    "leaf2 serves the host in this mode, alone where one leaf does."
    if es_mode == "all-active":
        return
    PREFERENCE.update(leaf1=30000)
    for name in ES_LEAVES:
        entry_mode(name, es_mode)
    leaf2_serves()


def _held(node, esi=ESI):
    "For what the hosts are kept off the port, or would be, and by what"
    es = evpn_zebra_es(node, esi)
    return es.get("linkHeldFor"), es.get("linkNotHeldFor"), es.get("linkHoldEffect")


def _given_up(mode, es_mode):
    if mode == "802.3ad":
        return "stop", None, "lacp-out-of-sync"
    if es_mode == "port-active" or mode == ADMIN_DOWN:
        return "stop", None, "admin-down"
    return None, "stop", "none"


@pytest.mark.parametrize("es_mode", ES_MODES)
def test_no_stop_comes(mode, leaf, es_mode):
    "The ports are given up for 10 s, and then they are as they were."
    _serves(es_mode)
    if (mode, es_mode) == ("active-backup", "all-active"):
        # nothing tells this host, and it goes on sending here
        file_is(leaf, False)
        assert segments_leave(leaf) is None
        return
    file_is(leaf, True)
    seen = {}

    def _asked():
        ask(leaf)
        file_is(leaf, False, 5)
        assert _held(leaf) == _given_up(mode, es_mode)
        assert out_of_sync(leaf) == (mode == "802.3ad")
        if es_mode != "all-active":
            topotest.expect_within(
                lambda: role(evpn_zebra_es(running().gears["leaf1"], ESI)),
                "df",
                REQUEST - 3,
                "leaf1 serves the host",
            )
        file_is(leaf, True, REQUEST + 10)
        # the link that told the host comes back when this leaf is elected again
        port_is(leaf, ON, 60)

    def _links():
        seen["links"] = told(leaf, _asked)

    seen["signs"] = signs(leaf, _links)
    if es_mode != "all-active":
        leaf2_serves()
    by_link = int(_given_up(mode, es_mode)[2] == "admin-down")
    assert seen["links"] == {"down": by_link, "up": by_link}
    assert any(seen["signs"]) == (mode == "802.3ad")


@pytest.fixture
def shared_beside(leaf):
    "leaf1 and leaf2 share the bond LAN, and leaf2 alone has the segment of the host."
    tgen = running()
    lan = {"name": LAN, "esi": LAN_ESI, "interface": LAN, "mode": "all-active"}
    try:
        for name in ES_LEAVES:
            node = tgen.gears[name]
            node.cmd_raises("ip link add %s type bond miimon 100 mode 802.3ad" % LAN)
            # a bond with LACP takes a dummy that was down once for one without a link
            node.cmd_raises(
                "ip link add %s type veth peer name %s-far" % (LAN_MEMBER, LAN_MEMBER)
            )
            node.cmd_raises("ip link set %s-far up" % LAN_MEMBER)
            node.cmd_raises("ip link set %s master %s" % (LAN_MEMBER, LAN))
            node.cmd_raises("ip link set %s up" % LAN_MEMBER)
            node.cmd_raises("ip link set %s master br0 up" % LAN)
            node.cmd_raises("bridge vlan add vid 100 dev %s" % LAN)
            data = {"frr-services:ethernet-segment": [lan]}
            edit_ok(node, "replace", segment_path(LAN), data)
        edit_ok(tgen.gears["leaf1"], "remove", segment_path(ES_IF))
        tgen.gears["hm"].cmd_raises("ip link set hm-eth0 down")
        yield leaf
    finally:
        tgen.gears["hm"].cmd_raises("ip link set hm-eth0 up")
        for name in ES_LEAVES:
            edit_ok(tgen.gears[name], "remove", segment_path(LAN))
            tgen.gears[name].cmd_raises("ip link del %s" % LAN)
            tgen.gears[name].cmd_raises("ip link del %s" % LAN_MEMBER)


@pytest.mark.parametrize("es_mode", ES_MODES)
def test_a_segment_that_nobody_else_has(mode, shared_beside, es_mode, record_property):
    "Its host has no other way, so it goes on beside the shared one that is given up."
    leaf = shared_beside
    entry_mode(leaf.name, es_mode)
    port_is(leaf, ON, 60)
    port_is(leaf, ON, 60, LAN_MEMBER, LAN_ESI)
    topotest.expect_within(
        lambda: role(evpn_zebra_es(leaf, ESI)), "df", 60, "leaf2 serves the host"
    )
    file_is(leaf, True)
    links = {}

    def _asked():
        ask(leaf)
        # this one speaks LACP whatever the host does
        gone = OPEN + ("stop", True)
        if mode == ADMIN_DOWN:
            gone = ((False, 1), ["stop"], "stop", False)
        port_is(leaf, gone, 5, LAN_MEMBER, LAN_ESI)
        file_is(leaf, False, 5)
        assert _held(leaf)[:2] == (None, None)

    sent, came = traffic(
        8, lambda: links.update(told(leaf, _asked)), leaves=(leaf.name,), back=True
    )
    record_property("lost from the host", json.dumps(sent))
    record_property("lost to the host", json.dumps(came))
    assert links == {"down": 0, "up": 0}
    worst = max(flow["unicast"]["lost"] for flow in (sent, came))
    assert worst < LOST_ALONE, (sent, came)
    # no stop came
    port_is(leaf, ON, REQUEST + 10, LAN_MEMBER, LAN_ESI)
    file_is(leaf, True)


def _gives(mode):
    "At an all-active segment there is something to give up if the host can hear of it."
    return mode != "active-backup"


def test_nobody_has_to_ask(mode, leaf):
    "leaf2 alone has the segment of the host, and no other one: nothing is waited for."
    leaf1 = running().gears["leaf1"]
    edit_ok(leaf1, "remove", segment_path(ES_IF))
    file_is(leaf, False, 20)
    assert segments_leave(leaf) is None
    entry_mode("leaf1", "all-active")
    topotest.expect_within(
        lambda: len(evpn_zebra_es(leaf, ESI).get("vteps", [])), 1, 30, "leaf1 is back"
    )
    file_is(leaf, _gives(mode))


def test_zebra_ends_alone(mode, leaf):
    "bgpd goes on, and so does the port: no request, no sign to the host."
    file_is(leaf, _gives(mode))
    leaf.vtysh_cmd("write memory")

    def _ends():
        failed = stop_router_daemons(get_topogen(), leaf.name, ["zebra"])
        assert not failed, failed
        file_is(leaf, False, 5)
        topotest.sleep(2, "the kernel goes on forwarding")
        start_again(leaf, "zebra")
        port_is(leaf, ON, 60)
        file_is(leaf, _gives(mode), 60)

    seen = {}
    seen["links"] = told(leaf, lambda: seen.update(signs=signs(leaf, _ends)))
    assert seen["links"] == {"down": 0, "up": 0}
    assert not any(seen["signs"])


def test_the_other_leaf_is_gone_at_the_start(mode, leaf):
    """leaf1 dies while leaf2 is stopped. The next zebra finds the port held, and does not
    wait for the routes of a dead neighbor for longer than 10 s, whatever the delay is.
    """
    if mode == "active-backup":
        pytest.skip("nothing is held at the port of this host")
    lacp = mode == "802.3ad"
    leaf1 = running().gears["leaf1"]
    file_is(leaf, True)
    leaf.vtysh_cmd("write memory")
    assert segments_leave(leaf) != "never"
    leaf.stop()
    try:
        assert out_of_sync(leaf) == lacp, "nobody has let the host come back"
        assert link(leaf)[0] == lacp
        kill(leaf1, "zebra", "bgpd")
    finally:
        leaf.start()
    try:
        port_is(leaf, off(mode, START), 10)
        port_is(leaf, ON, 25)
    finally:
        start_again(leaf1, "zebra", "bgpd")
