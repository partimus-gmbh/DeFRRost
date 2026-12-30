#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
How the port of a segment is held while its node can not serve the hosts: link-hold of the
node, and that of a segment in place of it.

leaf2 has the segment of the host at a bond, with LACP or active-backup, and one of a single
device beside it, which is a port of the bridge itself. The setting has each value, is not
there, or changes while the ports are held.
"""

import itertools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn import evpn_zebra_es  # noqa: E402
from lib.evpn_segment import (  # noqa: E402
    MULTIHOMING,
    link_hold_ok,
    no_segment_ok,
    segment_path,
)
from lib.md_cli import md_ok  # noqa: E402
from lib.mgmt_edit import config_loads_ok, datastore, edit_ok, edits_ok  # noqa: E402
from lib.stop_script import ask, file_is  # noqa: E402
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
from mh_host_common import host_bond, told  # noqa: E402
from mh_leaf_common import (  # noqa: E402
    ADMIN_DOWN,
    LONG,
    NO_UPLINK,
    ON,
    START,
    entry_mode,
    no_second_uplink,
    port_at,
    port_is,
    second_uplink,
    set_delay,
    set_uplink,
    uplink_counts,
)
from mh_port_down_common import AT_ONCE_S, OPEN  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LACP, NONE = "lacp-out-of-sync", "none"
VALUES = [LACP, ADMIN_DOWN, NONE]
UNSET = None
PLAIN, PLAIN_ESI = "plain0", "03:44:38:39:ff:ff:02:00:00:02"
SERVICES = "/frr-services:services"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])


def teardown_module(_mod):
    stop()


@pytest.fixture(scope="module", params=["active-backup", "802.3ad"])
def mode(request):
    running()
    host_bond(request.param)
    return request.param


@pytest.fixture
def leaf(mode):  # pylint: disable=unused-argument
    "leaf2 with both segments and one uplink that counts. Nobody has set how a port is held."
    node = running().gears["leaf2"]
    for name in ES_LEAVES:
        entry_mode(name, "all-active")
    node.cmd_raises("ip link add %s type dummy" % PLAIN)
    node.cmd_raises("ip link set %s master br0 up" % PLAIN)
    node.cmd_raises("bridge vlan add vid 100 dev %s" % PLAIN)
    entry = {
        "name": PLAIN,
        "esi": PLAIN_ESI,
        "interface": PLAIN,
        "mode": "single-active",
    }
    try:
        data = {"frr-services:ethernet-segment": [entry]}
        edit_ok(node, "replace", segment_path(PLAIN), data)
        link_hold_ok(node, UNSET)
        set_delay(node, LONG)
        uplink_counts(node, True)
        node.cmd_raises("ip link add uplink0 type veth peer name far0")
        port_is(node, ON, 60)
        port_is(node, ON, 60, PLAIN, PLAIN_ESI)
        converged(running())
        yield node
    finally:
        set_uplink(node, "up")
        no_second_uplink(node)
        uplink_counts(node, False)
        link_hold_ok(node, UNSET)
        no_segment_ok(node, PLAIN)
        node.cmd_raises("ip link del %s" % PLAIN)


def _look(node, port):
    "The port in the kernel, and what the show says of the setting and of the hold."
    name, esi = (None, ESI) if port == ES_IF else (PLAIN, PLAIN_ESI)
    es = evpn_zebra_es(node, esi)
    said = tuple(es.get(k) for k in ("linkHold", "linkHoldEffect", "linkNotHeldFor"))
    return port_at(node, name, esi), said


def _held(setting, speaks_lacp, why):
    "_look() for a port that is to be held by the setting. why None: it is not to be held."
    setting = setting or LACP
    effect = setting if setting != LACP or speaks_lacp else NONE
    if not why:
        return ON, (setting, effect, None)
    if effect == NONE:
        # at a start such a port serves at once, and there is no reason any more
        return ON, (setting, effect, why if why != START else None)
    if effect == LACP:
        return OPEN + (why, True), (setting, effect, None)
    return (((False, 1), [why], why, False)), (setting, effect, None)


def _both_are(node, mode, setting, why, limit=AT_ONCE_S):
    "Both ports are as this setting of the node wants it."
    for port, lacp in ((ES_IF, mode == "802.3ad"), (PLAIN, False)):
        topotest.expect_within(
            lambda port=port: _look(node, port),
            _held(setting, lacp, why),
            limit,
            "%s with %s" % (port, setting),
        )


def _remaining(node, esi):
    return evpn_zebra_es(node, esi).get("linkHoldRemainingSec")


#
# which setting counts
#


def test_the_setting_that_counts(leaf):
    "That of the segment, else that of the node, else the default: each with each."
    for node, own in itertools.product([UNSET] + VALUES, repeat=2):
        link_hold_ok(leaf, node)
        link_hold_ok(leaf, own, ES_IF)
        want = (own or node or LACP, node or LACP)

        def _shown():
            return tuple(
                evpn_zebra_es(leaf, e).get("linkHold") for e in (ESI, PLAIN_ESI)
            )

        topotest.expect_within(_shown, want, AT_ONCE_S, "%s, %s" % (node, own))


def test_both_in_one_commit(leaf):
    "The node's and the segment's come and go together."

    def _shown():
        return tuple(evpn_zebra_es(leaf, e).get("linkHold") for e in (ESI, PLAIN_ESI))

    entry = {"name": ES_IF, "link-hold": NONE}
    node = {"frr-services:multihoming": {"link-hold": ADMIN_DOWN}}
    own = {"frr-services:ethernet-segment": [entry]}
    edits_ok(leaf, [("merge", MULTIHOMING, node), ("merge", segment_path(ES_IF), own)])
    topotest.expect_within(_shown, (NONE, ADMIN_DOWN), AT_ONCE_S, "both came")
    edits_ok(
        leaf,
        [
            ("remove", MULTIHOMING + "/link-hold", None),
            ("remove", segment_path(ES_IF) + "/link-hold", None),
        ],
    )
    topotest.expect_within(_shown, (LACP, LACP), AT_ONCE_S, "both went")


#
# what each value does
#


@pytest.mark.parametrize("level", ["node", "segment"])
@pytest.mark.parametrize("value", [UNSET] + VALUES)
def test_what_a_value_does(mode, leaf, value, level):
    "The uplinks go, one comes back that leads nowhere, and then the routes come."
    for name in (None,) if level == "node" else (ES_IF, PLAIN):
        link_hold_ok(leaf, value, name)
    _both_are(leaf, mode, value, None)
    set_uplink(leaf, "down")
    _both_are(leaf, mode, value, NO_UPLINK)
    topotest.sleep(12, "the sessions are over")
    second_uplink(leaf)
    _both_are(leaf, mode, value, START)
    for port, esi in ((ES_IF, ESI), (PLAIN, PLAIN_ESI)):
        lacp = port == ES_IF and mode == "802.3ad"
        held = _held(value, lacp, START)[0] != ON
        left = _remaining(leaf, esi)
        assert (left is not None) == held, left
        assert not held or 0 < left <= LONG, left
    set_uplink(leaf, "up")
    _both_are(leaf, mode, value, None, 60)
    assert _remaining(leaf, ESI) is None
    converged(running())


#
# it changes while the ports are held
#

# each value in front of each other one, and behind it
CHANGES = [LACP, ADMIN_DOWN, NONE, LACP, NONE, ADMIN_DOWN, LACP]


def test_a_change_without_an_uplink(mode, leaf):
    "The port has the new way at once, and is let in with none."
    set_uplink(leaf, "down")
    _both_are(leaf, mode, UNSET, NO_UPLINK)
    for value in CHANGES + [ADMIN_DOWN, UNSET]:
        link_hold_ok(leaf, value)
        _both_are(leaf, mode, value, NO_UPLINK)
    set_uplink(leaf, "up")
    _both_are(leaf, mode, UNSET, None, 60)


def test_a_change_at_a_start(mode, leaf):
    "A port that is let in with none serves, and is not taken back for this start."
    link_hold_ok(leaf, ADMIN_DOWN)
    set_uplink(leaf, "down")
    _both_are(leaf, mode, ADMIN_DOWN, NO_UPLINK)
    topotest.sleep(12, "the sessions are over")
    second_uplink(leaf)
    _both_are(leaf, mode, ADMIN_DOWN, START)
    if mode == "802.3ad":
        link_hold_ok(leaf, LACP, ES_IF)
        port_is(leaf, OPEN + (START, True), AT_ONCE_S)
        link_hold_ok(leaf, ADMIN_DOWN, ES_IF)
        port_is(leaf, _held(ADMIN_DOWN, True, START)[0], AT_ONCE_S)
        link_hold_ok(leaf, UNSET, ES_IF)
        port_is(leaf, _held(ADMIN_DOWN, True, START)[0], AT_ONCE_S)
    link_hold_ok(leaf, NONE)
    _both_are(leaf, mode, NONE, None)
    link_hold_ok(leaf, ADMIN_DOWN)
    _both_are(leaf, mode, ADMIN_DOWN, None)
    set_uplink(leaf, "up")
    converged(running())


def test_a_change_while_the_port_serves(leaf):
    "Nothing is held, so no change is seen at the link."

    def _changes():
        for value in CHANGES + [UNSET]:
            link_hold_ok(leaf, value)
            topotest.expect_within(
                lambda value=value: evpn_zebra_es(leaf, ESI).get("linkHold"),
                value or LACP,
                AT_ONCE_S,
                "the setting is known",
            )

    assert told(leaf, _changes) == {"down": 0, "up": 0}
    assert port_at(leaf) == ON


def test_a_change_in_front_of_a_stop(mode, leaf):
    """The all-active port is given up where its host is told. With none it goes on, though
    the request stands, and a way to tell the host has it given up after all."""
    link_hold_ok(leaf, ADMIN_DOWN)
    file_is(leaf, True)
    ask(leaf)
    port_is(leaf, _held(ADMIN_DOWN, False, "stop")[0], 3)
    link_hold_ok(leaf, NONE)
    port_is(leaf, ON, 3)
    file_is(leaf, False, 3)
    # the request is over after 10 s, and nothing is given up any more
    topotest.sleep(12, "the request is over")
    link_hold_ok(leaf, UNSET)
    port_is(leaf, ON, 60)
    file_is(leaf, mode == "802.3ad", 10)


#
# the lines
#


def test_the_lines(leaf):
    "As an operator writes them in the MD-CLI, and what is there then."
    before = datastore(leaf, "running", SERVICES)["frr-services:services"]
    es = '/configure services ethernet-segment "%s"'
    esi = "03:44:38:39:ff:ff:01:00:00:%02x"
    lines = ["/configure services evpn multihoming link-hold lacp-out-of-sync"]
    for number, name in ((7, "web"), (8, "old"), (9, "test")):
        lines.append(es % ("rack7-" + name) + " esi " + esi % number)
        lines.append(es % ("rack7-" + name) + ' interface "bond%d"' % number)
    lines.append(es % "rack7-old" + " link-hold admin-down")
    lines.append(es % "rack7-test" + " link-hold none")
    names = ["rack7-web", "rack7-old", "rack7-test"]
    try:
        md_ok(leaf, ["edit-config exclusive"] + lines + ["commit", "quit-config"])
        now = datastore(leaf, "running", SERVICES)["frr-services:services"]
        assert now["evpn"]["multihoming"]["link-hold"] == LACP
        entries = {e["name"]: e.get("link-hold") for e in now["ethernet-segment"]}
        assert [entries[name] for name in names] == [None, ADMIN_DOWN, NONE]
        lines = ["delete %s link-hold" % (es % "rack7-old")]
        lines += ["delete %s" % (es % name) for name in names if name != "rack7-old"]
        lines += ["delete /configure services evpn multihoming link-hold"]
        md_ok(leaf, ["edit-config exclusive"] + lines + ["commit", "quit-config"])
        now = datastore(leaf, "running", SERVICES)["frr-services:services"]
        entries = {e["name"]: e.get("link-hold") for e in now["ethernet-segment"]}
        assert entries["rack7-old"] is None
        assert now.get("evpn", {}).get("multihoming", {}).get("link-hold") in (
            None,
            LACP,
        )
    finally:
        for name in names:
            edit_ok(leaf, "remove", segment_path(name))
    after = datastore(leaf, "running", SERVICES)["frr-services:services"]
    assert after["ethernet-segment"] == before["ethernet-segment"]


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
