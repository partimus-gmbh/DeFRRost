#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a host on two leaves loses in both directions when leaf2 boots, when its zebra
dies, when all of it is stopped and started, and when leaf1 goes. The host's two links
are a bond, with LACP or active-backup, and the segment is all-active or port-active.

The links to the host never go down for that, but for a host without LACP at a
port-active segment: the link is all that such a host can see. And leaf2 keeps the host
off for the boot, and for a stop that it is told of: leaf1 serves the segment too.

At the boot the system leaves the link to the host down, as the manual has it, and zebra
sets it up by "no shutdown" when it holds the port. So it is no matter how long the
daemons take for their start and their configuration.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn import evpn_zebra_es  # noqa: E402
from lib.mgmt_edit import config, config_loads_ok  # noqa: E402
from lib.stop_script import file_is, stop_all  # noqa: E402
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
from mh_df_common import role  # noqa: E402
from mh_df_filters import NON_DF_DROP, filters  # noqa: E402
from mh_host_common import bond, host_bond, told, traffic  # noqa: E402
from mh_leaf_common import (  # noqa: E402
    LONG,
    entry_mode,
    host_uses_leaf2,
    kill,
    leaf2_elected,
    leaf2_serves,
    says,
    set_delay,
    set_uplink,
    signs,
    start_again,
)
from mh_port_down_common import member  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])
    leaf = get_topogen().gears["leaf2"]
    config(leaf, "configure terminal\ninterface %s\n no shutdown\n" % member(leaf))


def teardown_module(_mod):
    stop()


@pytest.fixture(scope="module", params=["active-backup", "802.3ad"])
def mode(request):
    running()
    host_bond(request.param)
    return request.param


@pytest.fixture(params=["all-active", "port-active"])
def es_mode(request, mode):  # pylint: disable=unused-argument
    "leaf2 is the forwarder, and at a port-active segment it has the whole port."
    leaf = running().gears["leaf2"]
    set_delay(leaf, LONG)
    with leaf2_elected():
        for name in ES_LEAVES:
            entry_mode(name, request.param)
        leaf2_serves()
        yield request.param
    for name in ES_LEAVES:
        entry_mode(name, "all-active")


def _serves(leaf):
    "bgpd has the routes and zebra has the role that leaf2 had before."
    topotest.expect_within(
        lambda: says(leaf), (False, "in"), 90, "the first routes are in"
    )
    topotest.expect_within(
        lambda: role(evpn_zebra_es(leaf, ESI)), "df", 60, "leaf2 is the forwarder"
    )


def _boots(leaf, mode):
    kill(leaf, "zebra", "bgpd")
    set_uplink(leaf, "down")
    clear(leaf)
    leaf.cmd_raises("ip link del %s" % ES_IF)
    leaf.cmd_raises("ip link add %s type bond miimon 100" % ES_IF)
    bond(leaf, ES_IF, [member(leaf)], mode, left_down=True)
    build(leaf, "external")
    start_again(leaf, "zebra", "bgpd")
    topotest.sleep(3, "it hears nobody")
    set_uplink(leaf, "up")
    _serves(leaf)


def _zebra_dies(leaf, _mode):
    kill(leaf, "zebra")
    topotest.sleep(5, "the kernel goes on forwarding")
    start_again(leaf, "zebra")
    _serves(leaf)


def _stops(leaf, _mode):
    assert stop_all(leaf) != "never"
    topotest.sleep(5, "nobody is there")
    leaf.start()
    _serves(leaf)


def _the_other_goes(leaf, _mode):
    other = running().gears["leaf1"]
    kill(other, "zebra", "bgpd")
    other.cmd_raises("ip link set %s down" % member(other))
    topotest.sleep(8, "leaf2 is alone")
    other.cmd_raises("ip link set %s up" % member(other))
    start_again(other, "zebra", "bgpd")
    _serves(leaf)


EVENTS = {
    "boot": (_boots, 30, ["leaf1"]),
    "zebra": (_zebra_dies, 25, ES_LEAVES),
    "stop": (_stops, 40, ES_LEAVES),
    "peer": (_the_other_goes, 35, ES_LEAVES),
}


# in ms. A bond looks at its links so often, and the second time it acts
LINK = 200
# with the fast rate each side hears the other one once a second
LACP = 1000
# a node that is elected gives the one before it this time to close
ELECTION = 3000
# a known host is reached by the other node when the routes of this one are gone
ROUTES = 500


def _limits(mode, es_mode, event):
    """How long the host may lose what it sends, what it gets of broadcasts and what it gets
    of its own, and why. None: that has no bound, and is written down only."""
    if event == "peer":
        # leaf2 serves all the time, and the host has a link to it
        return LINK, LINK, LINK
    if es_mode == "port-active":
        if event == "zebra":
            # the new zebra has its port closed until bgpd says anew who forwards: the host
            # hears that it is to go, and that it is to come back
            return (2 * LACP,) * 3
        if event == "stop" and mode == "802.3ad":
            # leaf1 opens while leaf2 still runs, and the host goes and comes back by LACP
            return (3 * LACP,) * 3
        # leaf1 is elected and the host goes there, leaf2 is back and the host with it
        return (ELECTION + LACP + 2 * LACP,) * 3
    if event == "zebra":
        # the forwarder for broadcasts closes until bgpd says anew who it is
        return LINK, LACP, LINK
    if mode == "active-backup":
        # it hears one of its links alone, and nobody tells it which one the others send to
        return None, None, None
    # leaf1 takes the broadcasts over at once. When leaf2 is back leaf1 ends at once, and
    # leaf2 waits for the time of RFC 7432 before it forwards
    dark = ELECTION + LACP
    if event == "stop":
        # the node forwards what the host sends until the host has left, and the others send
        # to it until they know
        return LINK, dark, LACP
    return LINK, dark, ROUTES


def _sent():
    "How many frames each leaf has sent out of its link to the host."
    count = {}
    for name in ES_LEAVES:
        node = running().gears[name]
        shown = node.cmd_raises("ip -s -j link show %s" % member(node))
        count[name] = json.loads(shown)[0]["stats64"]["tx"]["packets"]
    return count


@pytest.mark.parametrize("event", list(EVENTS))
def test_what_is_lost(mode, es_mode, event, record_property):
    leaf = running().gears["leaf2"]
    happens, seconds, leaves = EVENTS[event]
    host_uses_leaf2(mode)
    if event == "stop":
        leaf.vtysh_cmd("write memory")
        # an all-active port whose host hears nothing goes on until zebra ends
        file_is(leaf, (mode, es_mode) != ("active-backup", "all-active"))
    seen = {}

    def _count():
        during = functools.partial(happens, leaf, mode)
        seen["links"] = told(leaf, lambda: seen.update(signs=signs(leaf, during)))

    before = _sent()
    out, back = traffic(seconds, _count, leaves, back=True)
    sent = {name: count - before[name] for name, count in _sent().items()}
    record_property("frames that left the ports to the host", str(sent))
    # every second frame is a broadcast, and there is one each ms
    lost = {
        "%s %s" % (what, way): 2 * got[what]["lost"]
        for way, got in (("from the host", out), ("to the host", back))
        for what in ("broadcast", "unicast")
    }
    twice = {
        "%s %s" % (what, way): got[what]["twice"]
        for way, got in (("from the host", out), ("to the host", back))
        for what in ("broadcast", "unicast")
    }
    record_property("lost, ms", str(lost))
    record_property("twice", str(twice))
    record_property("the sign, ms", str(20 * sum(seen["signs"])))
    record_property("the link", str(seen["links"]))
    topotest.logger.info("%s %s %s: %s, %s", mode, es_mode, event, lost, twice)

    if event != "boot":
        lacp = mode == "802.3ad"
        if es_mode == "port-active" and event == "zebra":
            # the new zebra closes the VLANs at once, and tells the host only when frr.conf is
            # read. If bgpd has opened them by then the host is told nothing
            tells = (0, 1)
        else:
            # a port that is given up says so, and one that goes on never does
            tells = (int(event == "stop" and (lacp or es_mode == "port-active")),)
        # with LACP the host hears it, else it sees it by the link alone
        links, signed = seen["links"], int(any(seen["signs"]))
        assert links["down"] == links["up"], links
        assert (signed if lacp else links["down"]) in tells, seen
        assert not (links["down"] if lacp else signed), seen
    sends, broadcasts, unicast = _limits(mode, es_mode, event)
    if (mode, es_mode) == ("active-backup", "all-active"):
        # leaf3 sends one flow to one of the leaves, whichever that is, and this host hears
        # the link to leaf2 alone. What it does not hear has left by leaf1, and no more is lost
        unicast = unicast + 2 * sent["leaf1"] if unicast else None
    for what, limit in (
        ("broadcast from the host", sends),
        ("unicast from the host", sends),
        ("broadcast to the host", broadcasts),
        ("unicast to the host", unicast),
    ):
        assert limit is None or lost[what] <= limit, (what, limit, lost)
    # what no node announces is flooded and passes on each node: so it is with the host
    # when the routes of leaf2 are gone, until those of leaf1 are there
    flooded = twice.pop("unicast to the host")
    assert 2 * flooded <= (ROUTES if event == "boot" else 0), flooded
    assert not any(twice.values()), twice
    leaf2_serves()


def _static_bond(leaf, ends, record_property):
    """What a host without LACP loses when leaf2 ends in this way and starts again. The
    broadcasts to it that came twice."""
    host_bond("balance-xor")
    set_delay(leaf, LONG)
    with leaf2_elected():
        for name in ES_LEAVES:
            entry_mode(name, "all-active")
    leaf2_serves()
    leaf.vtysh_cmd("write memory")
    file_is(leaf, False)

    def _event():
        ends()
        topotest.sleep(5, "nobody is there")
        leaf.start()
        _serves(leaf)

    out, back = traffic(40, _event, ES_LEAVES, back=True)
    lost = {
        "%s %s" % (what, way): 2 * got[what]["lost"]
        for way, got in (("from the host", out), ("to the host", back))
        for what in ("broadcast", "unicast")
    }
    record_property("lost, ms", str(lost))
    topotest.logger.info("balance-xor all-active stop: %s", lost)
    assert lost["broadcast to the host"] <= LACP + LINK, lost
    assert lost["unicast to the host"] <= ROUTES, lost
    return back["broadcast"]["twice"]


def test_a_static_bond(record_property):
    """Such a host speaks no LACP and hears nothing of a stop. It goes on sending to leaf2 in any
    case, so zebra has nothing to give up, and leaf1 takes the broadcasts over behind the end.
    """
    leaf = running().gears["leaf2"]

    def _ends():
        assert stop_all(leaf) is None

    _static_bond(leaf, _ends, record_property)


def test_a_block_that_zebra_left(record_property):
    """bgpd ends first, so zebra blocks the broadcasts at the port and leaves the filter there at
    its own end. The next zebra takes it away as soon as its bgpd says that leaf2 forwards: leaf1
    ends then, and nobody else lets them through."""
    leaf = running().gears["leaf2"]

    def _blocked():
        return NON_DF_DROP in filters(leaf, [ES_IF])

    def _ends():
        assert not _blocked()
        leaf.net.stopRouterDaemons("bgpd")
        topotest.expect_within(_blocked, True, 10, "the port is blocked")
        assert stop_all(leaf) is None
        assert _blocked()

    twice = _static_bond(leaf, _ends, record_property)
    assert not twice, twice
    topotest.expect_within(_blocked, False, 10, "the port is not blocked")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
