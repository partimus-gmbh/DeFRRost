#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A segment whose frames get to a VXLAN device in a way that its filters do not
cover: a device for one VNI in its bridge, or a sub-interface of its port in a
bridge of its own. zebra says "not enforced" with the reason, in the show and in
JSON, and the log has one warning that tells what to do, and one line once it is
over. "none" is for a segment whose port reaches no bridge with a VXLAN device.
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
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    DF,
    ES_IF,
    ESI,
    LEAVES,
    VNIS,
    add_external,
    add_per_vni,
    build,
    clear,
    bum_filter,
    device,
    give_vni,
    running,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

ENFORCED = ("enforced", None)
NOT_BRIDGED = ("none", "not bridged")
PER_VNI = ("not enforced", "per-VNI device %s unsupported" % device(100))
TAGGED = (
    "not enforced",
    "sub-interface %s.100 of the port is in br100, unsupported" % ES_IF,
)
BEGINS = "Ethernet segment %s on %s is NOT SUPPORTED: " % (ESI, ES_IF)
OVER = "Ethernet segment %s on %s: no unsupported VXLAN device" % (ESI, ES_IF)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "tagged")


def teardown_module(_mod):
    stop()


def _lines(leaf):
    "The lines of the log about what is not supported, in their order."
    log = leaf.net.getLog("log", "zebra")
    return [
        line[line.index("Ethernet segment") :]
        for line in log.splitlines()
        if BEGINS in line or OVER in line
    ]


def filter_is(leaf, want):
    """The state, and the reason that gives it. More can follow: a node whose
    VNIs have no device has no originator address either."""

    def _now():
        state, reason = bum_filter(leaf)
        return state, reason and reason.split("; ")[0]

    what = "%s: the state of the segment's filters" % leaf.name
    topotest.expect_within(_now, want, 60, what)


def _now(leaf):
    return leaf.cmd_raises("date +%Y-%m-%dT%H:%M:%S.%3N").strip()


def _looked(leaf, since):
    "A look at the devices that began after since has ended: the log is written then."

    def _began():
        seen = evpn_zebra_es(leaf, ESI)["bumFilter"].get("seenFrom")
        return bool(seen and seen > since)

    topotest.expect_within(_began, True, 60, "%s: a look since %s" % (leaf.name, since))


def _begins(leaf, before, *parts):
    "One line has come since, and it is a warning with these parts."
    _looked(leaf, _now(leaf))
    came = _lines(leaf)[before:]
    assert len(came) == 1 and came[0].startswith(BEGINS), came
    for part in parts:
        assert part in came[0], "no '%s' in: %s" % (part, came[0])


def _over(leaf, before):
    _looked(leaf, _now(leaf))
    came = _lines(leaf)[before:]
    assert len(came) == 1 and came[0].startswith(OVER), came


def _says_no_more(leaf, before):
    _looked(leaf, _now(leaf))
    assert len(_lines(leaf)) == before, _lines(leaf)[before:]


def _text(leaf):
    out = leaf.vtysh_cmd("show evpn es %s" % ESI)
    return [line.strip() for line in out.splitlines() if "BUM filter" in line]


@pytest.fixture
def leaf():
    "The DF, with its port in no bridge and nothing left to say."
    node = running().gears[DF]
    clear(node)
    filter_is(node, NOT_BRIDGED)
    yield node
    clear(node)
    filter_is(node, NOT_BRIDGED)


def test_the_start():
    """zebra started with sub-interfaces of the port in bridges without VLANs: one
    warning for the first one."""
    tgen = running()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])
    node = tgen.gears[DF]
    filter_is(node, TAGGED)
    assert "BUM filter: %s, %s" % TAGGED in _text(node)
    _begins(node, 0, "%s.100" % ES_IF, "br100", "NOT filtered", "external vnifilter")


def test_sub_interfaces(leaf):
    "They come and go while zebra runs. Without them the segment needs no filter."
    before = len(_lines(leaf))
    build(leaf, "tagged")
    filter_is(leaf, TAGGED)
    _begins(leaf, before, "%s.100" % ES_IF, "br100", "NOT filtered")
    before += 1
    leaf.cmd_raises("ip link set %s.100 nomaster" % ES_IF)
    filter_is(leaf, (TAGGED[0], TAGGED[1].replace("100", "200")))
    _says_no_more(leaf, before)
    leaf.cmd_raises("ip link set %s.200 nomaster" % ES_IF)
    filter_is(leaf, NOT_BRIDGED)
    _over(leaf, before)


def test_a_bridge_without_a_vxlan_device(leaf):
    "A sub-interface in a bridge that has no VXLAN device: none is needed there."
    before = len(_lines(leaf))
    build(leaf, "tagged")
    filter_is(leaf, TAGGED)
    leaf.cmd_raises("ip link del %s" % device(200))
    leaf.cmd_raises("ip link del %s" % device(100))
    filter_is(leaf, ("none", "no VXLAN device in br100"))
    _over(leaf, before + 1)


def test_devices_for_one_vni(leaf):
    """One warning for two such devices, none more for the passes that follow, and
    one line when the last one has gone. The next one is a new begin."""
    before = len(_lines(leaf))
    build(leaf, "per-vni")
    filter_is(leaf, PER_VNI)
    _begins(leaf, before, device(100), "br0", "NOT filtered", "external vnifilter")
    before += 1

    # one goes: zebra looks again, and it is not over
    leaf.cmd_raises("ip link del %s" % device(100))
    filter_is(leaf, (PER_VNI[0], PER_VNI[1].replace("100", "200")))
    _says_no_more(leaf, before)

    # the kernel has no external device up beside one for a VNI on the same port
    leaf.cmd_raises("ip link del %s" % device(200))
    filter_is(leaf, ("none", "no VXLAN device in br0"))
    _over(leaf, before)
    before += 1
    for vni in VNIS:
        add_external(leaf, device(vni))
        give_vni(leaf, device(vni), vni)
    filter_is(leaf, ENFORCED)
    _says_no_more(leaf, before)

    for vni in VNIS:
        leaf.cmd_raises("ip link del %s" % device(vni))
    add_per_vni(leaf, 200, "br0")
    filter_is(leaf, (PER_VNI[0], PER_VNI[1].replace("100", "200")))
    _begins(leaf, before, device(200), "br0")


def test_supported_devices_say_nothing(leaf):
    "Two devices in external mode: the filters come in, the log has no line."
    before = len(_lines(leaf))
    build(leaf, "external")
    filter_is(leaf, ENFORCED)
    _says_no_more(leaf, before)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
