# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A default instance that `no router bgp` only hides, while it is hidden
and after `router bgp` revived it: the show commands that read its EVPN
state and the configuration writer answer, bgpd stays alive, and bgpd
reports no leak at its end.

bgp_delete() (bgpd/bgpd.c) hides a default instance while an instance
of a VRF imports through its VPN tables, instead of freeing it: the
instance stays in bgpd's list. `import vrf default` in VRF RED makes RED
such an importer; classic `no router bgp` does not refuse it, as RED
neither exports nor imports from the VPN. When the hidden instance was the EVPN
instance, the delete freed its EVPN state; it now makes that state anew
and empty. So, by decision, a default instance created again starts with
the default EVPN settings: `flooding disable` and `rd 1:1` given before
the delete are gone afterwards. The hiding delete leaves bgpd without an
EVPN instance. VRF RED takes EVPN (`advertise-all-vni`) and gives it up
(`no advertise-all-vni`), which makes the hidden instance the EVPN
instance again and leads the EVPN show commands to it. A `no
advertise-all-vni` in RED without the flag would change nothing
(bgp_evpn_advertise_all_vni_unset() in bgpd/bgp_evpn_cfg.c). The module ends
with the default instance hidden once more, so bgpd's exit frees what a hiding
delete made anew.

No table: the replies of the show commands are not recorded, a reply
that arrives is what the module asks for, besides the few values it names.
"""

import os
import sys

import pytest
from lib import vty_recorder
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from instance_tables import strict_json, DEF, observe

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic instance commands"
    ),
]

ROUTER = DEF[0]
L2VPN = "address-family l2vpn evpn"
# Two EVPN settings of the default instance, given before its delete.
FLOODING = [[ROUTER, L2VPN], "flooding disable"]
RD = [[ROUTER, L2VPN], "rd 1:1"]
EVPN_SETTINGS = [ROUTER, L2VPN, FLOODING[1], RD[1], "exit-address-family", "exit"]

# VRF RED imports from the default instance, so that its delete hides it.
RED_IMPORTS = [
    [
        "router bgp 65001 vrf RED",
        "address-family ipv4 unicast",
        "import vrf default",
        "exit-address-family",
        "exit",
    ]
]
HIDE = [["no " + ROUTER]]
REVIVE = [[ROUTER, "exit"]]
# VRF RED takes EVPN and gives it up: the unset of a set flag makes the
# default instance the EVPN instance. Without the set, the unset changes
# nothing (decision B-e): the hidden default would stay without the role.
RED_GIVES_UP_EVPN = [
    [
        "router bgp 65001 vrf RED",
        L2VPN,
        "advertise-all-vni",
        "exit-address-family",
        "exit",
    ],
    [
        "router bgp 65001 vrf RED",
        L2VPN,
        "no advertise-all-vni",
        "exit-address-family",
        "exit",
    ],
]

# The readers of the EVPN state of an instance that a show command or the
# configuration writer reaches while the default instance is hidden.
SHOWS = [
    "show bgp l2vpn evpn next-hops",
    "show bgp l2vpn evpn next-hops json",
    "show bgp l2vpn evpn vni",
    "show bgp l2vpn evpn vni json",
    "show bgp l2vpn evpn import-rt",
    "show bgp l2vpn evpn es-vrf",
    "show bgp vrf default vni",
    "show bgp vrf default vni json",
    "show bgp vrfs default",
    "show bgp vrfs default json",
    "show running-config",
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def given(r1, blocks):
    """Each block of lines in the configuration mode of a session of its
    own: every line answers CMD_SUCCESS."""
    for lines in blocks:
        setup = ["enable", "configure terminal"] + lines
        replies = vty_recorder.Recorder(r1).run(setup)
        refused = [
            "%r: %s %r" % (line, vty_recorder.code_name(reply.code), reply.output)
            for line, reply in zip(setup, replies)
            if reply.code != vty_recorder.CMD_SUCCESS
        ]
        assert not refused, "\n".join(refused)


def answers(r1):
    """Each command of SHOWS in a session of its own: bgpd answers each.
    The Replies by command."""
    replies = {}
    for line in SHOWS:
        try:
            enable, reply = vty_recorder.Recorder(r1).run(["enable", line])
        except AssertionError as error:
            raise AssertionError(
                "bgpd did not answer %r: %s" % (line, error)
            ) from error
        assert enable.code == vty_recorder.CMD_SUCCESS, enable
        replies[line] = reply
    return replies


def instance_count(r1):
    """The number of instances bgpd on r1 has, printed by the
    configuration or not: the count of its list."""
    enable, reply = vty_recorder.Recorder(r1).run(["enable", "show bgp router json"])
    assert (enable.code, reply.code) == (
        vty_recorder.CMD_SUCCESS,
        vty_recorder.CMD_SUCCESS,
    ), (enable, reply)
    count = strict_json(vty_recorder.text(reply.output))["bgpInstanceCount"]
    assert type(count) is int, count
    return count


def hidden_state(r1):
    """The default instance is hidden: bgpd still counts it beside RED,
    and the configuration does not print it."""
    assert instance_count(r1) == 2
    assert [[], ROUTER] not in observe(r1)


def shown_json(replies, line):
    "The reply to line, a JSON document of a show that succeeded."
    reply = replies[line]
    assert reply.code == vty_recorder.CMD_SUCCESS, "%r: %s %r" % (
        line,
        vty_recorder.code_name(reply.code),
        reply.output,
    )
    return strict_json(vty_recorder.text(reply.output))


def test_hidden_default_instance(tgen):
    """Hide the default instance, read its EVPN state, make it the EVPN
    instance and read again, revive it and read again, hide it for the
    exit. bgpd answers every command."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    given(r1, [EVPN_SETTINGS] + RED_IMPORTS)
    tree = observe(r1)
    assert FLOODING in tree and RD in tree

    given(r1, HIDE)
    hidden_state(r1)
    answers(r1)

    given(r1, RED_GIVES_UP_EVPN)
    replies = answers(r1)
    # the EVPN state the hiding delete made anew: empty, flooding by default
    vni = shown_json(replies, "show bgp l2vpn evpn vni json")
    assert vni["numL2Vnis"] == 0, vni
    assert vni["flooding"] == "Head-end replication", vni
    assert shown_json(replies, "show bgp l2vpn evpn next-hops json") == []

    given(r1, REVIVE)
    assert instance_count(r1) == 2
    tree = observe(r1)
    assert [[], ROUTER] in tree
    # it was deleted: created again, it has the default flooding mode and
    # no configured RD
    assert FLOODING not in tree and RD not in tree
    answers(r1)

    given(r1, HIDE)
    hidden_state(r1)
    answers(r1)
    assert not tgen.routers_have_failure()


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
