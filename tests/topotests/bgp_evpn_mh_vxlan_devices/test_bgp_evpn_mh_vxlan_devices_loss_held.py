#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
How long a host loses frames while leaf2 has no uplink, and at a stop that zebra is asked
for, by the way that its port is held: LACP, also at a host that asks for a frame each 30 s
alone, links that are set down, and neither. A network behind a port of each leaf stands
for a single-active segment.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn import evpn_zebra_es  # noqa: E402
from lib.mgmt_edit import config_loads_ok  # noqa: E402
from lib.stop_script import file_is, segments_leave  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_LEAVES,
    ESI,
    LEAVES,
    running,
    start,
    stop,
)
from mh_df_common import role  # noqa: E402
from mh_host_common import HOST_BOND, lacp_rate, told, traffic  # noqa: E402
from mh_leaf_common import (  # noqa: E402
    ADMIN_DOWN,
    LONG,
    NO_UPLINK,
    ON,
    PREFERENCE,
    entry_mode,
    host_and_hold,
    host_uses_leaf2,
    leaf2_serves,
    port_is,
    says,
    set_delay,
    set_uplink,
    uplink_counts,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SLOW = "802.3ad slow"
NETWORK = "network"
NETWORK_DOWN = "network admin-down"
# the host, and the modes of a segment that it can have
HOSTS = [
    ("802.3ad", "all-active"),
    ("802.3ad", "port-active"),
    (SLOW, "all-active"),
    (SLOW, "port-active"),
    ("active-backup", "port-active"),
    (ADMIN_DOWN, "all-active"),
    (ADMIN_DOWN, "port-active"),
    (NETWORK, "single-active"),
    (NETWORK_DOWN, "single-active"),
]
# In ms: from the host, broadcast to it, unicast to it. About twice the worst that was seen.
# What nobody tells the other leaves they miss 9 s later. At an all-active segment that is
# what they send to the host by leaf2: the broadcasts, and the flows that fall to it.
STOP = {
    "all-active": (1000, 6000, 1000),
    "port-active": (3000, 3000, 3000),
    "single-active": (1000, 1000, 1000),
}
UPLINKS = {
    "all-active": (1000, 12000, 12000),
    "port-active": (16000, 16000, 16000),
    "single-active": (16000, 16000, 16000),
}


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])


def teardown_module(_mod):
    stop()


def _network():
    "A bridge in the place of the host's bond, and the frames are those of a host in it."
    hm = running().gears["hm"]
    for command in (
        "ip link set hm-eth0 nomaster",
        "ip link set hm-eth1 nomaster",
        "ip link del %s" % HOST_BOND,
        "ip link add %s type bridge" % HOST_BOND,
        "ip link set hm-eth0 master %s up" % HOST_BOND,
        "ip link set hm-eth1 master %s up" % HOST_BOND,
        "ip link add link %s name %s.100 type vlan id 100" % (HOST_BOND, HOST_BOND),
        "ip link set %s promisc on up" % HOST_BOND,
        "ip link set %s.100 up" % HOST_BOND,
    ):
        hm.cmd_raises(command)


def _rate(rate):
    "The host sends to both leaves for that, so both have to serve."
    for name in ES_LEAVES:
        entry_mode(name, "all-active")
    lacp_rate(rate)


@pytest.fixture(scope="module", params=HOSTS, ids=" ".join)
def host(request):
    "The host, and leaf2 is the forwarder of its segment."
    kind, es_mode = request.param
    hm = running().gears["hm"]
    if "forward_delay" in hm.cmd("ip -d link show %s" % HOST_BOND):
        hm.cmd_raises("ip link del %s" % HOST_BOND)
    if kind in (NETWORK, NETWORK_DOWN):
        host_and_hold(ADMIN_DOWN if kind == NETWORK_DOWN else "active-backup")
        _network()
    elif kind == SLOW:
        host_and_hold("802.3ad")
        _rate("slow")
    else:
        host_and_hold(kind)
    leaf = running().gears["leaf2"]
    set_delay(leaf, LONG)
    PREFERENCE.update(leaf1=30000)
    for name in ES_LEAVES:
        entry_mode(name, es_mode)
    leaf2_serves()
    if kind == SLOW:
        topotest.sleep(35, "what was heard while the bond came up is over")
    yield request.param
    PREFERENCE.update(leaf1=50000)
    if kind == SLOW:
        _rate("fast")


def _serves(leaf):
    topotest.expect_within(
        lambda: says(leaf), (False, "in"), 90, "the first routes are in"
    )
    port_is(leaf, ON, 60)
    topotest.expect_within(
        lambda: role(evpn_zebra_es(leaf, ESI)), "df", 60, "leaf2 is the forwarder"
    )


def _uplinks_go(leaf):
    set_uplink(leaf, "down")
    topotest.expect_within(
        lambda: _why(leaf), NO_UPLINK, 5, "the port is held, or would be"
    )
    topotest.sleep(15, "the sessions are over")
    set_uplink(leaf, "up")
    _serves(leaf)


def _why(leaf):
    es = evpn_zebra_es(leaf, ESI)
    return es.get("linkHeldFor") or es.get("linkNotHeldFor")


def _stops(leaf):
    assert segments_leave(leaf) != "never"
    leaf.stop()
    topotest.sleep(5, "nobody is there")
    leaf.start()
    _serves(leaf)


def _measure(leaf, host, during, seconds, record_property):
    "What the host lost of what it sent and of what it was sent, in ms."
    kind, es_mode = host
    if kind in ("active-backup", ADMIN_DOWN):
        host_uses_leaf2(kind)
    seen = {}

    def _during():
        seen["links"] = told(leaf, lambda: during(leaf))

    out, back = traffic(seconds, _during, back=True)
    ways = (("from the host", out), ("to the host", back))
    # every second frame is a broadcast, and there is one each ms
    lost, twice = (
        {
            "%s %s" % (what, way): times * got[what][key]
            for way, got in ways
            for what in ("broadcast", "unicast")
        }
        for key, times in (("lost", 2), ("twice", 1))
    )
    record_property("lost, ms", str(lost))
    record_property("twice", str(twice))
    record_property("the link", str(seen["links"]))
    topotest.logger.info(
        "NUMBERS %s %s %s: lost %s, twice %s, link %s",
        kind,
        es_mode,
        during.__name__,
        lost,
        twice,
        seen["links"],
    )
    return lost, twice, seen["links"]


def _in_limits(host, limits, lost, twice):
    kind, es_mode = host
    sent, broadcast, unicast = limits[es_mode]
    assert (
        max(lost["broadcast from the host"], lost["unicast from the host"]) <= sent
    ), lost
    if es_mode != "all-active":
        # at no moment do two leaves serve it
        assert not any(twice.values()), twice
    elif kind == ADMIN_DOWN:
        # it takes frames from one link alone, and the leaves send to it by any of them
        return
    assert lost["broadcast to the host"] <= broadcast, lost
    assert lost["unicast to the host"] <= unicast, lost


def test_the_uplinks_go(host, record_property):
    "Nobody but the host can hear it of leaf2."
    leaf = running().gears["leaf2"]
    kind, es_mode = host
    uplink_counts(leaf, True)
    try:
        lost, twice, links = _measure(leaf, host, _uplinks_go, 40, record_property)
    finally:
        set_uplink(leaf, "up")
        uplink_counts(leaf, False)
    down = kind in (ADMIN_DOWN, NETWORK_DOWN) or (kind, es_mode) == (
        "active-backup",
        "port-active",
    )
    assert links["down"] == links["up"] == int(down), links
    _in_limits(host, UPLINKS, lost, twice)
    leaf2_serves()


def test_a_stop(host, record_property):
    leaf = running().gears["leaf2"]
    leaf.vtysh_cmd("write memory")
    file_is(leaf, True)
    lost, twice, _ = _measure(leaf, host, _stops, 45, record_property)
    _in_limits(host, STOP, lost, twice)
    leaf2_serves()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
