#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
frr-bfd in mgmtd, without bfdd: what mgmtd takes and refuses decides
alone.

- A tree with every kind of session, a profile that names a key chain
  and a reflector entry is committed through the MD-CLI, compare shows
  it before the commit, info shows it after, and its lines typed into an
  empty candidate give the same tree.
- Every refusal of the schema and of frr-bfd's rules comes back from a
  commit of the MD-CLI with its text, and running stays as it was.
- BFD has no configuration but frr-bfd's: the classic bfd node is not a
  command.
- A key chain of frr-key-chain that frr-bfd names cannot be deleted, one
  that nothing names can. A chain of the classic key chain commands
  cannot be named.
"""

import json
import os

import pytest
from lib import key_chain_config
from lib.md_cli import body, md_ok
from lib.mgmt_edit import config, datastore, refused, rejections, vtysh_lines
from lib.topogen import Topogen

pytestmark = [pytest.mark.bfdd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

BFD = "/configure bfd"
L3 = '/configure services l3vpn "default" bfd'
RED = '/configure services l3vpn "RED" bfd'
TOP = "/frr-bfd:bfd"
L3VPNS = "/frr-services:services/l3vpn"
KEY_CHAINS = "/frr-key-chain:key-chains"

# Every kind of session, a profile that names a key chain, a reflector entry.
TREE = [
    BFD + ' profile "P1" detect-multiplier 5',
    BFD + ' profile "P1" transmit-interval 100',
    BFD + ' profile "P1" authentication key-chain "KC"',
    BFD + ' profile "P1" authentication meticulous true',
    BFD + " sbfd-reflector 100 last-discriminator 199",
    L3 + ' single-hop fe80::2 "r1-eth0" profile "P1"',
    L3 + ' single-hop 192.0.2.2 "r1-eth1" source-address 192.0.2.1',
    L3 + " multi-hop 2001:db8:2::2 2001:db8:1::1 minimum-ttl 250",
    L3 + ' sbfd "init1" source-address 2001:db8:1::1',
    L3 + ' sbfd "init1" initiator address 2001:db8:9::9',
    L3 + ' sbfd "init1" initiator remote-discriminator 7',
    L3 + ' sbfd "echo1" source-address 2001:db8:1::1',
    L3 + ' sbfd "echo1" echo',
    L3 + ' sbfd "echo1" srv6 source-address 2001:db8:1::1',
    L3 + ' sbfd "echo1" srv6 segment [2001:db8:b::1 2001:db8:a::1]',
    L3 + ' sbfd "mh1" source-address 10.0.0.1',
    L3 + ' sbfd "mh1" multi-hop true',
    L3 + ' sbfd "mh1" minimum-ttl 200',
    L3 + ' sbfd "mh1" initiator address 10.9.9.9',
    L3 + ' sbfd "mh1" initiator remote-discriminator 8',
    L3 + ' sbfd "mh1" srv6 source-address 2001:db8:1::1',
    L3 + ' sbfd "mh1" srv6 segment [2001:db8:c::1]',
]

TOP_JSON = {
    "frr-bfd:bfd": {
        "profile": [
            {
                "name": "P1",
                "detect-multiplier": 5,
                "transmit-interval": 100,
                "authentication": {"key-chain": "KC", "meticulous": True},
            }
        ],
        "sbfd-reflector": [
            {
                "first-discriminator": 100,
                "last-discriminator": 199,
            }
        ],
    }
}

SESSIONS_JSON = {
    "single-hop": [
        {"address": "192.0.2.2", "interface": "r1-eth1", "source-address": "192.0.2.1"},
        {"address": "fe80::2", "interface": "r1-eth0", "profile": "P1"},
    ],
    "multi-hop": [
        {
            "address": "2001:db8:2::2",
            "source-address": "2001:db8:1::1",
            "minimum-ttl": 250,
        }
    ],
    "sbfd": [
        {
            "name": "echo1",
            "source-address": "2001:db8:1::1",
            "echo": {},
            "srv6": {
                "source-address": "2001:db8:1::1",
                "segment": ["2001:db8:b::1", "2001:db8:a::1"],
            },
        },
        {
            "name": "init1",
            "source-address": "2001:db8:1::1",
            "initiator": {"address": "2001:db8:9::9", "remote-discriminator": 7},
        },
        {
            "name": "mh1",
            "source-address": "10.0.0.1",
            "multi-hop": True,
            "minimum-ttl": 200,
            "initiator": {"address": "10.9.9.9", "remote-discriminator": 8},
            "srv6": {"source-address": "2001:db8:1::1", "segment": ["2001:db8:c::1"]},
        },
    ],
}

# What a commit on top of TREE adds, and the text it is refused with.
MH_LL = "a multi-hop session takes no link-local address"
REFUSALS = [
    (
        "meticulous-without-key-chain",
        [BFD + ' profile "P2" authentication meticulous true'],
        "meticulous needs key-chain at the same place.",
    ),
    (
        "multi-hop-families",
        [L3 + " multi-hop 2001:db8:2::3 10.0.0.1"],
        "address and source-address are of different families.",
    ),
    (
        "single-hop-families",
        [L3 + ' single-hop 192.0.2.2 "r1-eth1" source-address 2001:db8::5'],
        "address and source-address are of different families.",
    ),
    (
        "sbfd-initiator-families",
        [L3 + ' sbfd "init1" initiator address 10.9.9.9'],
        "initiator address and source-address are of different families.",
    ),
    (
        "sbfd-echo-without-srv6",
        ["delete " + L3 + ' sbfd "echo1" srv6'],
        "An S-BFD echo session needs srv6.",
    ),
    (
        "profile-missing",
        [L3 + ' single-hop 192.0.2.2 "r1-eth1" profile "NOPE"'],
        'Invalid leafref value "NOPE"',
    ),
    (
        "key-chain-missing",
        [BFD + ' profile "P1" authentication key-chain "NOPE"'],
        'Invalid leafref value "NOPE"',
    ),
    (
        "profile-in-use-deleted",
        ["delete " + BFD + ' profile "P1"'],
        'Invalid leafref value "P1"',
    ),
    (
        "minimum-ttl-single-hop-sbfd",
        [L3 + ' sbfd "init1" minimum-ttl 10'],
        "minimum-ttl applies to multi hop S-BFD sessions only.",
    ),
    (
        "reflector-last-below-first",
        [BFD + " sbfd-reflector 100 last-discriminator 99"],
        "last-discriminator is lower than first-discriminator.",
    ),
    (
        "sbfd-without-mode",
        [L3 + ' sbfd "nomode" source-address 2001:db8:1::1'],
        'Mandatory choice "mode"',
    ),
    (
        "multi-hop-link-local",
        [L3 + " multi-hop fe80::5 2001:db8:1::1"],
        "l3vpn default: bfd multi-hop fe80::5 2001:db8:1::1: %s (fe80::5)" % MH_LL,
    ),
    (
        "multi-hop-link-local-source",
        [L3 + " multi-hop 2001:db8:2::3 fe80::1"],
        "l3vpn default: bfd multi-hop 2001:db8:2::3 fe80::1: %s (fe80::1)" % MH_LL,
    ),
    (
        "sbfd-multi-hop-link-local",
        [
            L3 + ' sbfd "mh2" source-address 2001:db8:1::1',
            L3 + ' sbfd "mh2" multi-hop true',
            L3 + ' sbfd "mh2" initiator address fe80::9',
            L3 + ' sbfd "mh2" initiator remote-discriminator 9',
        ],
        "l3vpn default: bfd sbfd mh2: %s (fe80::9)" % MH_LL,
    ),
    (
        "sbfd-multi-hop-link-local-source",
        [
            L3 + ' sbfd "mh3" source-address fe80::1',
            L3 + ' sbfd "mh3" multi-hop true',
            L3 + ' sbfd "mh3" initiator address 2001:db8:9::9',
            L3 + ' sbfd "mh3" initiator remote-discriminator 9',
        ],
        "l3vpn default: bfd sbfd mh3: %s (fe80::1)" % MH_LL,
    ),
    (
        "sbfd-name-in-two-l3vpns",
        [
            RED + ' sbfd "init1" source-address 2001:db8:1::1',
            RED + ' sbfd "init1" initiator address 2001:db8:9::9',
            RED + ' sbfd "init1" initiator remote-discriminator 7',
        ],
        "bfd sbfd init1: in l3vpn RED and in l3vpn default: "
        "an S-BFD session name is unique on the router",
    ),
    (
        "multi-hop-unspecified-source",
        [L3 + " multi-hop 2001:db8:2::3 ::"],
        "The unspecified address names no system.",
    ),
    (
        "single-hop-unspecified-peer",
        [L3 + ' single-hop 0.0.0.0 "r1-eth1"'],
        "The unspecified address names no system.",
    ),
    (
        "multi-hop-mapped-peer",
        [L3 + " multi-hop ::ffff:10.0.9.9 2001:db8:1::1"],
        "An IPv4-mapped IPv6 address is refused: give the IPv4 address.",
    ),
    (
        "sbfd-initiator-authentication",
        [L3 + ' sbfd "init1" authentication key-chain "KC"'],
        "authentication does not apply to S-BFD sessions.",
    ),
    (
        "sbfd-echo-authentication",
        [L3 + ' sbfd "echo1" authentication key-chain "KC"'],
        "authentication does not apply to S-BFD sessions.",
    ),
    (
        "sbfd-initiator-receive-interval",
        [L3 + ' sbfd "init1" receive-interval 300'],
        "receive-interval does not apply to an S-BFD initiator.",
    ),
    (
        "sbfd-echo-minimum-ttl",
        [
            L3 + ' sbfd "echo2" source-address 2001:db8:1::1',
            L3 + ' sbfd "echo2" multi-hop true',
            L3 + ' sbfd "echo2" minimum-ttl 10',
            L3 + ' sbfd "echo2" echo',
            L3 + ' sbfd "echo2" srv6 source-address 2001:db8:1::1',
            L3 + ' sbfd "echo2" srv6 segment [2001:db8:a::1]',
        ],
        "minimum-ttl does not apply to S-BFD echo sessions.",
    ),
    (
        "sbfd-ipv4-initiator-without-srv6",
        ["delete " + L3 + ' sbfd "mh1" srv6'],
        "An IPv4 S-BFD initiator needs srv6.",
    ),
    (
        "reflector-overlap",
        [
            BFD + " sbfd-reflector 150 last-discriminator 250",
        ],
        "The sbfd reflector entries 100-199 and 150-250 overlap",
    ),
]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def canon(data):
    """data with every list of entries in one order: libyang orders the
    entries of a list by its own rule. A leaf-list keeps its order."""
    if isinstance(data, dict):
        return {key: canon(value) for key, value in data.items()}
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return sorted(
            (canon(entry) for entry in data),
            key=lambda e: json.dumps(e, sort_keys=True),
        )
    return data


def want():
    "TREE as bfd_config() reads it."
    return canon(TOP_JSON), canon(SESSIONS_JSON)


def l3vpn_entries(node, name="running"):
    "The l3vpn entries of a datastore."
    return datastore(node, name, L3VPNS).get("frr-services:l3vpn", [])


def bfd_config(node, name="running"):
    "frr-bfd's configuration of a datastore: (top, sessions of l3vpn default)."
    top = datastore(node, name, TOP)
    sessions = {}
    for l3vpn in l3vpn_entries(node, name):
        if l3vpn["name"] == "default":
            sessions = l3vpn.get("frr-bfd:bfd", {})
    return canon(top), canon(sessions)


def configure(node, lines):
    "Commit lines in an exclusive MD-CLI session of their own."
    return md_ok(
        node, ["edit-config exclusive"] + lines + ["commit", "exit all", "quit-config"]
    )


def clear(node):
    "No frr-bfd configuration, no l3vpn."
    lines = []
    if datastore(node, "running", TOP).get("frr-bfd:bfd"):
        lines.append("delete " + BFD)
    for l3vpn in l3vpn_entries(node):
        lines.append('delete /configure services l3vpn "%s"' % l3vpn["name"])
    if lines:
        configure(node, lines)
    assert bfd_config(node) == ({}, {})


def with_tree(node):
    "TREE committed alone."
    clear(node)
    configure(node, TREE)
    assert bfd_config(node) == want()


def md_refused(node, what, lines, message):
    """lines committed in an exclusive MD-CLI session must be refused with
    message, and leave running as it was."""
    before = bfd_config(node)
    status, out = vtysh_lines(
        node, ["/!md-cli", "edit-config exclusive"] + lines + ["commit", "quit-config"]
    )
    refused(node, what, status, out, message)
    assert bfd_config(node) == before
    return out


def key_chains(node):
    "The names of the key chains in running."
    data = datastore(node, "running", KEY_CHAINS)
    chains = data.get("frr-key-chain:key-chains", {}).get("key-chain", [])
    return sorted(chain["name"] for chain in chains)


#
# tests
#


def test_tree_compare_commit_info(tgen):
    """The tree with every kind of session: compare shows it before the
    commit, running holds it after, info shows it, and the lines of info
    full-context typed into an empty candidate give the same tree."""
    r1 = tgen.gears["r1"]
    clear(r1)
    # the echo line ends at a container and moves the context there
    out = md_ok(
        r1,
        ["edit-config exclusive"]
        + TREE
        + ["exit all", "compare", "commit", "quit-config"],
    )
    added = [line[1:].strip() for line in out.splitlines() if line.startswith("+")]
    for line in (
        "bfd {",
        'profile "P1" {',
        "detect-multiplier 5",
        "key-chain KC",
        "sbfd-reflector 100 {",
        'single-hop "fe80::2" "r1-eth0" {',
        'multi-hop "2001:db8:2::2" "2001:db8:1::1" {',
        'sbfd "echo1" {',
    ):
        assert line in added, (line, out)
    # the segments in the order given
    at = added.index("segment 2001:db8:b::1")
    assert added[at + 1] == "segment 2001:db8:a::1", out
    assert bfd_config(r1) == want()

    tree = body(md_ok(r1, ["info " + BFD]))
    assert 'profile "P1" {' in tree, tree
    data = json.loads(body(md_ok(r1, ["info json " + BFD])))
    assert canon(data) == canon(TOP_JSON), data

    lines = []
    for place in (BFD, L3):
        lines += [
            line.strip()
            for line in body(md_ok(r1, ["info full-context " + place])).splitlines()
        ]
    assert any(line.startswith(L3 + ' sbfd "echo1" srv6') for line in lines), lines
    clear(r1)
    configure(r1, lines)
    assert bfd_config(r1) == want()


@pytest.mark.parametrize(
    "lines,message", [case[1:] for case in REFUSALS], ids=[case[0] for case in REFUSALS]
)
def test_refusal(tgen, lines, message):
    "A commit on top of the tree is refused with its text, running stays."
    r1 = tgen.gears["r1"]
    if bfd_config(r1) != want():
        with_tree(r1)
    md_refused(r1, lines[0], lines, message)


def test_classic_bfd_node_is_no_command(tgen):
    """The classic bfd node is no command of the configuration, and leaves
    frr-bfd's configuration as it is."""
    r1 = tgen.gears["r1"]
    with_tree(r1)
    status, out = vtysh_lines(r1, ["configure terminal", "bfd"])
    bad = rejections(out)
    assert bad and bad[0].lstrip().startswith("% Unknown command"), (status, out)
    assert bfd_config(r1) == want()
    clear(r1)


def test_key_chain_named_by_frr_bfd(tgen):
    """A key chain of frr-key-chain that a profile of frr-bfd names is not
    deleted: the commit is refused and the key chain stays. A key chain
    that nothing names is deleted. Once the profile names another one, the
    first is deleted. With no chain of frr-key-chain left, a chain of the
    classic commands is taken, and a profile that names it is refused."""
    r1 = tgen.gears["r1"]
    with_tree(r1)
    assert key_chains(r1) == ["KC", "KC2"]
    md_refused(
        r1, "delete KC", [key_chain_config.delete("KC")], 'Invalid leafref value "KC"'
    )
    assert key_chains(r1) == ["KC", "KC2"]
    assert bfd_config(r1) == want()

    configure(
        r1,
        [
            BFD + ' profile "P1" authentication key-chain "KC2"',
            key_chain_config.delete("KC"),
        ],
    )
    assert key_chains(r1) == ["KC2"]
    clear(r1)
    configure(r1, [key_chain_config.delete("KC2")])
    assert key_chains(r1) == []

    config(
        r1,
        "configure terminal\nkey chain CLASSIC\n key 1\n  key-string fourteenbytes1\n"
        "  cryptographic-algorithm cleartext\n exit\nexit\n",
    )
    md_refused(
        r1,
        "profile names CLASSIC",
        [BFD + ' profile "P1" authentication key-chain "CLASSIC"'],
        'Invalid leafref value "CLASSIC"',
    )
    config(r1, "configure terminal\nno key chain CLASSIC\n")
