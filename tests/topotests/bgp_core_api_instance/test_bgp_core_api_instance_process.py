# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the configuration commands answer and change that are given outside
an instance and act on the process, and the two BGP commands of an
interface: the local MAC of a VNI, the alias of a community, no-rib and
the advertisement delay of the process, MPLS forwarding and the L3VPN
switching of an interface. One table is of a command of an instance: the
shutdown with a message that is too long. The tables are built and
checked as test_bgp_core_api_instance.py says, on the helpers of
instance_tables.py.
Their recorded files are under vty_rows_process/, taken from the code before
the commands were touched (pytest option --vty-record) and never written
by a comparing run.

Every table starts from the configuration r1 starts with and passes
alone. What these commands store is not of an instance, so making the
instances anew does not take it back: every table takes back what it
stored in its own last rows, also the instances that local_mac removes.

The local MAC of a VNI needs a VNI that zebra knows. local_mac has none,
so every setting that reaches the VNI answers with its error, and every
removal succeeds: a VNI that is not live has no route to withdraw.
local_mac_vni has one: its test gives r1 a VXLAN device, lets the default
instance advertise all VNIs and waits for the VNI. That table starts from
the configuration r1 starts with and those two lines.

Not in a table: the answer of the two commands of an interface for an
interface without BGP data (bgpd gives every interface its data when it
makes it), and the local MAC while the default instance is hidden (the
same text as without an instance). The probe has both
(tests/bgpd/test_bgp_instance_cli_process.c). A table sees no call, no route
and neither of the two alias tables beyond what the configuration prints.
"""

import contextlib
import functools
import json
import os
import sys

import pytest
from lib import topotest
from lib import vty_recorder
from lib.owned_steps import owned_steps
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from instance_tables import (
    strict_json,
    DEF,
    RED,
    assert_baseline,
    observe,
    table_differences,
    tables_with_another_start,
    to_baseline,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic instance commands"
    ),
]

ROWS = os.path.join(CWD, "vty_rows_process")

# The configuration tree of bgpd when r1 had started.
STARTED = {}

# Outside any instance: the configuration mode.
CONFIG = []
# An interface of r1, and one that r1 does not have.
LINK = ["interface r1-eth0"]
GHOST = ["interface ghost0"]

LOCAL_MAC = "bgp local-mac vni"
MAC = "00:11:22:33:44:55"
OTHER_MAC = "00:aa:bb:cc:dd:ee"
ALIAS = "bgp community alias"
NO_RIB = "bgp no-rib"
DELAY = "bgp advertisement-delay"
INSTANCE_DELAY = "advertisement-delay"
MESSAGE = "bgp shutdown message "
FORWARDING = "mpls bgp forwarding"
SWITCHING = "mpls bgp l3vpn-multi-domain-switching"

# The instances of r1/frr.conf made again, for a table that removed them.
INSTANCES_AGAIN = [
    (CONFIG, "router bgp 65001"),
    (DEF, "bgp router-id 10.0.0.1"),
    (DEF, "neighbor 192.0.2.2 remote-as 65002"),
    (CONFIG, "router bgp 65001 vrf RED"),
    (RED, "bgp router-id 10.0.0.1"),
    (RED, "neighbor 192.0.2.6 remote-as 65002"),
]

# Two aliases, each in both alias tables.
TWO_ALIASES = [
    (CONFIG, ALIAS + " 65000:1 A"),
    (CONFIG, ALIAS + " 65000:2 B"),
]


def config(commands):
    "The commands in the configuration mode."
    return [(CONFIG, command) for command in commands]


def both(commands):
    "The commands in the default instance and then in the instance of the VRF."
    return [(context, command) for context in (DEF, RED) for command in commands]


TABLES = {
    # No VNI: the command finds the default instance, asks for the VNI and
    # answers with its error. Both ends of the two ranges and one step
    # outside each, an address that is none, and both forms without the
    # default instance, where the address is still looked at first. The
    # last rows make the instances again.
    "local_mac": config(
        [
            LOCAL_MAC + " 100 mac " + MAC + " seq 0",
            LOCAL_MAC + " 100 mac " + MAC + " seq 0",
            LOCAL_MAC + " 200 mac " + OTHER_MAC + " seq 7",
            LOCAL_MAC + " 1 mac " + MAC + " seq 4294967295",
            LOCAL_MAC + " 16777215 mac " + MAC + " seq 0",
            LOCAL_MAC + " 0 mac " + MAC + " seq 0",
            LOCAL_MAC + " 16777216 mac " + MAC + " seq 0",
            LOCAL_MAC + " 100 mac " + MAC + " seq 4294967296",
            LOCAL_MAC + " 100 mac zz seq 0",
            LOCAL_MAC + " 100 mac 00:11:22:33:44 seq 0",
            LOCAL_MAC + " 100 mac " + MAC,
            "no " + LOCAL_MAC + " 100 mac " + MAC,
            "no " + LOCAL_MAC + " 100 mac " + MAC,
            "no " + LOCAL_MAC + " 200 mac " + OTHER_MAC,
            "no " + LOCAL_MAC + " 1 mac " + MAC,
            "no " + LOCAL_MAC + " 16777215 mac " + MAC,
            "no " + LOCAL_MAC + " 0 mac " + MAC,
            "no " + LOCAL_MAC + " 16777216 mac " + MAC,
            "no " + LOCAL_MAC + " 100 mac zz",
            "no " + LOCAL_MAC + " 100 mac " + MAC + " seq 0",
            "no router bgp 65001 vrf RED",
            "no router bgp 65001",
            LOCAL_MAC + " 100 mac " + MAC + " seq 0",
            LOCAL_MAC + " 100 mac " + MAC + " seq 0",
            LOCAL_MAC + " 100 mac zz seq 0",
            "no " + LOCAL_MAC + " 100 mac " + MAC,
            "no " + LOCAL_MAC + " 100 mac " + MAC,
            "no " + LOCAL_MAC + " 100 mac zz",
        ]
    )
    + INSTANCES_AGAIN,
    # An alias, the same pair again, the alias for another community and
    # another alias for the community, a large community, a text that is
    # no community, and the removals: of a pair that is not there, of
    # each pair, and of one pair twice.
    "community_alias": config(
        [
            ALIAS + " 65000:1 A",
            ALIAS + " 65000:1 A",
            ALIAS + " 65000:2 A",
            ALIAS + " 65000:1 B",
            ALIAS + " 65000:1:1 L",
            ALIAS + " 65000:2 B",
            ALIAS + " foo X",
            ALIAS + " 65000:3",
            "no " + ALIAS + " foo X",
            "no " + ALIAS + " 65000:9 Z",
            "no " + ALIAS + " 65000:1",
            "no " + ALIAS + " 65000:1 A",
            "no " + ALIAS + " 65000:1 A",
            "no " + ALIAS + " 65000:1:1 L",
            "no " + ALIAS + " 65000:2 B",
        ]
    ),
    # The removal takes the community out of one table and the alias it
    # is given out of the other. Given an alias that no community has, it
    # leaves the alias A behind. The next command finds that alias, and
    # then the alias B of its own community.
    "community_alias_left_behind": TWO_ALIASES
    + config(
        [
            "no " + ALIAS + " 65000:1 X",
            ALIAS + " 65000:2 A",
            "no " + ALIAS + " 65000:2 B",
        ]
    ),
    # The same with the alias the community has: nothing is left behind.
    "community_alias_removed": TWO_ALIASES
    + config(
        [
            "no " + ALIAS + " 65000:1 A",
            ALIAS + " 65000:2 A",
            "no " + ALIAS + " 65000:2 B",
        ]
    ),
    # The same with the alias of the other community: the removal takes
    # that alias out, and the next command is taken.
    "community_alias_other_removed": TWO_ALIASES
    + config(
        [
            "no " + ALIAS + " 65000:1 B",
            ALIAS + " 65000:2 A",
            "no " + ALIAS + " 65000:1 B",
            "no " + ALIAS + " 65000:2 B",
        ]
    ),
    # Each form twice: the second finds the option as it wants it and
    # says so.
    "no_rib": config(
        [
            NO_RIB,
            NO_RIB,
            "no " + NO_RIB,
            "no " + NO_RIB,
            NO_RIB,
            "no " + NO_RIB,
        ]
    ),
    # Both ends of the range and one step outside it. The removal takes
    # any number of the range. Then the delay of the process against the
    # delay of an instance: either form of the process writes every
    # instance.
    "advertisement_delay_process": config(
        [
            DELAY + " 5",
            DELAY + " 5",
            DELAY + " 1",
            DELAY + " 3600",
            DELAY + " 0",
            DELAY + " 3601",
            DELAY,
            "no " + DELAY,
            "no " + DELAY,
            DELAY + " 7",
            "no " + DELAY + " 99",
            DELAY + " 7",
            "no " + DELAY + " 3601",
            "no " + DELAY + " 0",
            "no " + DELAY + " 7",
        ]
    )
    + [
        (DEF, INSTANCE_DELAY + " 9"),
        (CONFIG, DELAY + " 5"),
        (RED, INSTANCE_DELAY + " 9"),
        (CONFIG, DELAY + " 9"),
        (DEF, INSTANCE_DELAY + " 12"),
        (CONFIG, "no " + DELAY),
        (RED, INSTANCE_DELAY + " 12"),
        (CONFIG, "no " + DELAY),
    ],
    # Each command and its removal twice, on a link of r1 and on an
    # interface that r1 does not have, then both flags together. The last
    # row removes the interface that the table made.
    "mpls_bgp_interface": [
        (context, command)
        for context in (LINK, GHOST)
        for command in [
            FORWARDING,
            FORWARDING,
            "no " + FORWARDING,
            "no " + FORWARDING,
            SWITCHING,
            SWITCHING,
            "no " + SWITCHING,
            "no " + SWITCHING,
            FORWARDING,
            SWITCHING,
            "no " + FORWARDING,
            "no " + SWITCHING,
        ]
    ]
    + [(CONFIG, "no interface ghost0")],
    # The shutdown of an instance with a message of more than 255 bytes,
    # in one word and in two: refused. The table of the messages that are
    # taken is test_bgp_core_api_instance_restart_notes.py's. Then a message of 255
    # bytes, which the instance takes after the refusals.
    "shutdown_message_long": both(
        [
            MESSAGE + "m" * 256,
            MESSAGE + "m" * 256,
            MESSAGE + "m" * 127 + " " + "n" * 128,
            MESSAGE + "m" * 300,
            MESSAGE + "m" * 127 + " " + "n" * 127,
            "no bgp shutdown",
        ]
    ),
}

# The local MAC of a VNI that is there: both forms, each twice and with
# other values, and a VNI that is not there next to it. The last rows take
# back every address the table gave.
VNI = "local_mac_vni"
VNI_STEPS = config(
    [
        LOCAL_MAC + " 100 mac " + MAC + " seq 0",
        LOCAL_MAC + " 100 mac " + MAC + " seq 0",
        LOCAL_MAC + " 100 mac " + MAC + " seq 5",
        LOCAL_MAC + " 100 mac " + OTHER_MAC + " seq 4294967295",
        LOCAL_MAC + " 200 mac " + MAC + " seq 0",
        "no " + LOCAL_MAC + " 200 mac " + MAC,
        "no " + LOCAL_MAC + " 100 mac " + MAC,
        "no " + LOCAL_MAC + " 100 mac " + MAC,
        "no " + LOCAL_MAC + " 100 mac " + OTHER_MAC,
    ]
)
# What r1 gets for that table: a VXLAN device of the VNI on a bridge.
# Each step with the command that takes it back (None: the device it changes goes).
VNI_DEVICES = [
    ("ip link add br100 type bridge", "ip link del br100"),
    (
        "ip link add vxlan100 type vxlan id 100 dstport 4789 local 192.0.2.1 nolearning",
        "ip link del vxlan100",
    ),
    ("ip link set vxlan100 master br100", None),
    ("ip link set br100 up", None),
    ("ip link set vxlan100 up", None),
]
VNI_CONFIG = [
    "enable",
    "configure terminal",
    "router bgp 65001",
    "address-family l2vpn evpn",
    "advertise-all-vni",
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    STARTED["tree"] = observe(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


# What the table with a VNI starts with beyond the configuration r1 starts
# with: the entries its test configures, each with the lines it stands under.
VNI_START = [
    [["router bgp 65001"], "address-family l2vpn evpn"],
    [["router bgp 65001", "address-family l2vpn evpn"], "advertise-all-vni"],
    [["router bgp 65001"], "exit-address-family"],
]


def start_additions(started, start):
    """The entries that start has and started has not, each with the lines
    above it (the same line under another instance is another entry).
    started has nothing that start lacks."""
    more = vty_recorder.tree_delta(started, start)
    removed = [entry for change in more for entry in change["removed"]]
    assert not removed, removed
    return [entry for change in more for entry in change["added"]]


def test_tables_start_alike(tgen):
    """Every recorded table of this module starts from the same
    configuration: the one r1 starts with. The table with a VNI has the
    three entries more that its test gives, under the default instance."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    other = tables_with_another_start(ROWS, set(TABLES) | {VNI}, STARTED["tree"])
    assert other == [VNI + ".json"], "tables with another start: %s" % other
    start = vty_recorder.load_table(os.path.join(ROWS, VNI + ".json"))["start"]
    assert start_additions(STARTED["tree"], start) == VNI_START


@pytest.mark.parametrize("name", sorted(TABLES))
def test_table(tgen, name):
    "The steps of the table answer and change what its recorded table says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = table_differences(
        tgen.gears["r1"],
        STARTED["tree"],
        TABLES[name],
        ROWS,
        name,
        tgen.logdir,
    )
    assert not bad, "\n".join(bad)
    # the table itself took back what it stored outside the instances
    assert_baseline(tgen.gears["r1"], STARTED["tree"])


def bgpd_json(r1, command):
    """What bgpd on r1 answers to a show command, parsed: bgpd itself has to
    answer success (vtysh exits 0 on a warning of the daemon, so its exit
    status says nothing about that)."""
    enable, reply = vty_recorder.Recorder(r1).run(["enable", command])
    assert (enable.code, reply.code) == (
        vty_recorder.CMD_SUCCESS,
        vty_recorder.CMD_SUCCESS,
    ), (enable, reply)
    return strict_json(vty_recorder.text(reply.output))


def vni_known(r1):
    """Whether bgpd on r1 has VNI 100. The reply has to agree with itself:
    the three counts are numbers, the total is the sum of the two kinds,
    every member that is an object is a VNI entry, stands under the decimal
    spelling of its VNI as bgpd writes it and has one of the two kinds, and
    there are as many entries of each kind as its count says. A reply that
    is no JSON object, or whose counts or entries do not agree, is an error. False says only that VNI 100
    is not established as present by this reply (the caller that waits for
    the VNI asks again): that there is NO VNI is no_vni()'s to say. Fields
    that only describe a VNI are not looked at."""
    reply = bgpd_json(r1, "show bgp l2vpn evpn vni json")
    assert isinstance(reply, dict), reply
    counts = [reply.get(key) for key in ("numVnis", "numL2Vnis", "numL3Vnis")]
    assert all(type(count) is int for count in counts), reply
    assert counts[0] == counts[1] + counts[2], reply
    # a member under a number or with an object as its value is an entry
    entries = {
        key: value
        for key, value in reply.items()
        if key.isdigit() or isinstance(value, dict)
    }
    kinds = {"L2": 0, "L3": 0}
    for key, entry in entries.items():
        assert isinstance(entry, dict), reply
        # the key and the entry's own VNI: the same canonical decimal string
        assert key.isdigit() and key == str(int(key)), reply
        assert 1 <= int(key) <= 16777215, reply
        assert entry.get("vni") == key, reply
        assert entry.get("type") in kinds, reply
        kinds[entry["type"]] += 1
    assert [kinds["L2"], kinds["L3"]] == counts[1:], reply
    return "100" in entries


def link_names(r1):
    "The names of the links of r1, each whole as the kernel has it."
    links = json.loads(r1.cmd_raises("ip -j link show"))
    assert isinstance(links, list) and links, links
    return {link["ifname"] for link in links}


# What bgpd answers when it has no VNI at all, and when the MAC table of a
# VNI is empty: the members of those documents (the counts are compared,
# a member that describes has to be a text and is not read).
NO_VNI_KEYS = {
    "advertiseAllVnis",
    "flooding",
    "vxlanFlooding",
    "numVnis",
    "numL2Vnis",
    "numL3Vnis",
}
NO_MAC = {"numPrefix": 0, "numPaths": 0}


def all_zero(document, names):
    "Each of these members of the document is the integer 0 (False is not)."
    return all(
        type(document.get(name)) is int and document[name] == 0 for name in names
    )


def no_vni(r1):
    """bgpd on r1 has no VNI: its reply has the shape of the document it
    writes for that. Exactly the members it always has, the three counts at
    the integer 0, and a text in each member that describes (what the text
    says is not looked at). "Nothing there" is not concluded from a reply
    that has anything else in it."""
    reply = bgpd_json(r1, "show bgp l2vpn evpn vni json")
    counts = ["numVnis", "numL2Vnis", "numL3Vnis"]
    return (
        isinstance(reply, dict)
        and set(reply) == NO_VNI_KEYS
        and all_zero(reply, counts)
        # the members that describe are texts, whatever they say: not objects
        and all(type(reply[name]) is str for name in NO_VNI_KEYS - set(counts))
    )


def no_local_mac(r1):
    """The MAC table of VNI 100 on r1 is empty (a MAC without an address is
    in that table): the reply is exactly the document bgpd writes for an
    empty table, two counts at 0 and no other member."""
    reply = bgpd_json(r1, "show bgp vni 100 type macip mac json")
    return (
        isinstance(reply, dict)
        and set(reply) == set(NO_MAC)
        and all_zero(reply, list(NO_MAC))
    )


def test_local_mac_of_a_vni(tgen):
    """The table of the local MAC while r1 has VNI 100. r1 gets the VXLAN
    device for it and loses it afterwards, so the other tables see no VNI
    whenever they run.

    What the fixture promises, and no more: it removes the devices that
    THIS test made (a device that was there before is not touched), a
    removal that fails is an error, and the configuration is put back from
    the first change on, whatever fails in between. When all of that went
    without an error, the links of r1 are the ones from before by name and
    bgpd answers, in a well-formed reply, that it has no VNI at all (r1
    has none of its own in this topology). Where a
    step failed, that step's error fails the test and the last check is
    not made: which of several errors is the one reported is not
    promised."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    links_before = link_names(r1)
    with contextlib.ExitStack() as cleanup:
        cleanup.enter_context(owned_steps(r1, VNI_DEVICES))
        # before the first change of the configuration. It runs before the
        # devices go: bgpd then has no VNI of its own accord
        cleanup.callback(to_baseline, r1, STARTED["tree"])
        to_baseline(r1, STARTED["tree"])
        replies = vty_recorder.Recorder(r1).run(VNI_CONFIG)
        refused = [
            "%r: %s" % (line, vty_recorder.code_name(reply.code))
            for line, reply in zip(VNI_CONFIG, replies)
            if reply.code != vty_recorder.CMD_SUCCESS
        ]
        assert not refused, "\n".join(refused)
        known = functools.partial(vni_known, r1)
        _, got = topotest.run_and_expect(known, True, count=60, wait=1)
        assert got, "bgpd did not get VNI 100"
        bad = vty_recorder.check_table(
            r1,
            VNI_STEPS,
            os.path.join(ROWS, VNI + ".json"),
            tgen.logdir,
            vty_recorder.recording(),
        )
        # what the rows found first: a later failure does not hide it
        assert not bad, "\n".join(bad)
        # the VNI is there after the last row as it was before the first (not
        # looked at between the rows), and no address of the table is left
        assert vni_known(r1)
        assert no_local_mac(r1)
    # every step before this went without an error
    assert link_names(r1) == links_before
    assert no_vni(r1)
