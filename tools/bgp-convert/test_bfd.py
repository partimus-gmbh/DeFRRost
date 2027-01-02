# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of bfd.py: classic bfd blocks as frr-bfd's tree in the YANG section.
python3 -m pytest.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bfd  # noqa: E402
import classic  # noqa: E402

IFACES = (
    "interface eth0\n"
    " ip address 10.0.1.1/24\n"
    " ipv6 address 2001:db8:1::1/64\n"
    "exit\n"
    "interface eth1 vrf blue\n"
    " ip address 10.0.2.1/24\n"
    "exit\n"
    "interface lo\n"
    " ip address 10.0.9.1/32\n"
    "exit\n"
    "!\n"
)


def convert(block, head=IFACES, section=None):
    "(the converted text, the section's document, Result)."
    text = head + block
    if section is not None:
        text += "!\nyang-config json\n" + json.dumps(section, indent=2) + "\n"
    new, res = bfd.convert_text(text)
    doc = None
    if new is not None and bfd.DIVIDER in new:
        doc = json.loads(new.split(bfd.DIVIDER + "\n", 1)[1])
    return new, doc, res


def vrf_entry(doc, name="default"):
    for entry in doc["frr-vrf:vrf"]:
        if entry["name"] == name:
            return entry
    return None


def entries(doc, kind, name="default"):
    return vrf_entry(doc, name)["frr-bfd:bfd"][kind]


@pytest.mark.parametrize(
    "line,want",
    [
        ("shutdown", {"admin-state": "disable"}),
        ("no shutdown", {}),
        ("passive-mode", {"passive": True}),
        ("no passive-mode", {}),
        ("log-session-changes", {"log-session-changes": True}),
        ("demand-mode", {"demand-mode": True}),
        ("echo-mode", {"echo": {"enabled": True}}),
        ("no echo-mode", {}),
        ("detect-multiplier 3", {}),
        ("detect-multiplier 5", {"detect-multiplier": 5}),
        ("receive-interval 300", {}),
        ("receive-interval 1000", {"receive-interval": 1000}),
        ("transmit-interval 300", {}),
        ("transmit-interval 100", {"transmit-interval": 100}),
        ("echo-interval 50", {}),
        (
            "echo-interval 200",
            {"echo": {"transmit-interval": 200, "receive-interval": 200}},
        ),
        ("echo transmit-interval 50", {}),
        ("echo transmit-interval 70", {"echo": {"transmit-interval": 70}}),
        ("echo receive-interval disabled", {"echo": {"receive-interval": 0}}),
        ("echo receive-interval 80", {"echo": {"receive-interval": 80}}),
        ("authentication key-chain KC", {"authentication": {"key-chain": "KC"}}),
    ],
)
def test_single_hop_setting(line, want):
    "A setting equal to the classic default is unset, others are kept."
    _, doc, res = convert(
        "bfd\n peer 10.0.1.2 interface eth0\n  %s\n exit\nexit\n" % line
    )
    assert res.ok and not res.unplaced
    entry = entries(doc, "single-hop")[0]
    assert entry.pop("address") == "10.0.1.2"
    assert entry.pop("interface") == "eth0"
    assert entry == want


def test_later_line_wins_and_no_unsets():
    _, doc, _ = convert(
        "bfd\n peer 10.0.1.2 interface eth0\n  detect-multiplier 5\n"
        "  authentication key-chain KC\n  authentication algorithm meticulous\n"
        "  no detect-multiplier\n  no authentication key-chain KC\n exit\nexit\n"
    )
    assert entries(doc, "single-hop") == [{"address": "10.0.1.2", "interface": "eth0"}]


def test_peer_without_interface_takes_the_covering_one():
    _, doc, res = convert("bfd\n peer 10.0.1.2\n peer 2001:db8:1::2\nexit\n")
    assert [(e["address"], e["interface"]) for e in entries(doc, "single-hop")] == [
        ("10.0.1.2", "eth0"),
        ("2001:db8:1::2", "eth0"),
    ]
    assert [n[2] for n in res.notes] == ["interface eth0 covers the peer"] * 2


def test_peer_of_a_vrf_takes_the_interface_naming_it():
    _, doc, _ = convert("bfd\n peer 10.0.2.2 vrf blue\nexit\n")
    assert entries(doc, "single-hop", "blue") == [
        {"address": "10.0.2.2", "interface": "eth1"}
    ]


@pytest.mark.parametrize(
    "head,reason",
    [
        ("", bfd.NO_INTERFACE % "10.0.1.2"),
        (
            IFACES + "interface eth2\n ip address 10.0.1.9/24\nexit\n",
            bfd.INTERFACES % ("10.0.1.2", "eth0, eth2"),
        ),
    ],
)
def test_peer_without_interface_refuses_the_file(head, reason):
    new, _, res = convert("bfd\n peer 10.0.1.2\nexit\n", head=head)
    assert new is None
    assert [r[2] for r in res.refusals] == [reason]


def test_multi_hop_and_its_vrf_entry_made():
    _, doc, _ = convert(
        "bfd\n peer 10.0.9.2 multihop local-address 10.0.9.1 vrf red\n"
        "  minimum-ttl 250\n  minimum-ttl 254\n  transmit-interval 100\n"
        " exit\nexit\n"
    )
    assert vrf_entry(doc, "red") == {
        "name": "red",
        "frr-bfd:bfd": {
            "multi-hop": [
                {
                    "address": "10.0.9.2",
                    "source-address": "10.0.9.1",
                    "transmit-interval": 100,
                }
            ]
        },
    }


def test_vrf_entry_of_a_linux_vrf():
    doc = {"frr-vrf:vrf": [{"name": "a-tenant-name-of-24-chr", "linux-vrf": "red"}]}
    assert bfd.merge(doc, {}, {"red": {"x": 1}}) == {
        "frr-vrf:vrf": [
            {
                "name": "a-tenant-name-of-24-chr",
                "linux-vrf": "red",
                "frr-bfd:bfd": {"x": 1},
            }
        ]
    }


@pytest.mark.parametrize(
    "lines,reason",
    [
        (
            " peer 10.0.9.2 multihop local-address 10.0.9.1\n  echo-mode\n",
            bfd.NO_PLACE % ("echo/enabled", "multi-hop"),
        ),
        (
            " peer 10.0.1.2 interface eth0\n  minimum-ttl 200\n",
            bfd.SINGLE_HOP_TTL,
        ),
        (
            " peer 2001:db8::9 bfd-mode sbfd-init bfd-name S1 local-address"
            " 2001:db8::1 remote-discr 9\n  authentication key-chain KC\n",
            bfd.AUTH_SBFD,
        ),
        (
            " peer 10.0.1.2 interface eth0\n  profile NOPE\n",
            bfd.UNDEFINED_PROFILE % "NOPE",
        ),
        (" frobnicate\n", bfd.UNKNOWN),
        (
            " peer 10.0.9.2 multihop local-address 10.0.9.1 vrf a-name-of-16-chr\n",
            bfd.model.VRF_NAME,
        ),
    ],
)
def test_line_without_a_place_is_listed(lines, reason):
    new, _, res = convert("bfd\n" + lines + " exit\nexit\n")
    assert new is not None
    assert [u[2] for u in res.unplaced] == [reason]


def test_refused_entry_is_listed_with_its_lines():
    _, doc, res = convert(
        "bfd\n peer 10.0.9.9 bfd-mode sbfd-init bfd-name S4 local-address 10.0.9.1"
        " remote-discr 7\n  detect-multiplier 4\n exit\n"
        " peer ::ffff:10.0.1.2 interface eth0\n exit\nexit\n"
    )
    assert [u[2] for u in res.unplaced] == [
        bfd.IPV4_INITIATOR % "10.0.9.9",
        bfd.IPV4_INITIATOR % "10.0.9.9",
        bfd.MAPPED % "::ffff:10.0.1.2",
    ]
    assert doc is None


def test_sbfd_peers():
    _, doc, res = convert(
        "bfd\n"
        " peer 2001:db8::9 bfd-mode sbfd-init bfd-name S1 multihop local-address"
        " 2001:db8::1 remote-discr 9 srv6-source-ipv6 2001:db8::1 srv6-encap-data"
        " 2001:db8:a::1 2001:db8:b::1\n  minimum-ttl 200\n exit\n"
        " peer 2001:db8::1 bfd-mode sbfd-echo bfd-name E1 local-address"
        " 2001:db8::1 vrf blue srv6-source-ipv6 2001:db8::1 srv6-encap-data"
        " 2001:db8:a::1\n  transmit-interval 100\n exit\nexit\n"
    )
    assert res.ok and not res.unplaced and not res.notes
    assert entries(doc, "sbfd") == [
        {
            "name": "S1",
            "source-address": "2001:db8::1",
            "multi-hop": True,
            "initiator": {"address": "2001:db8::9", "remote-discriminator": 9},
            "srv6": {
                "source-address": "2001:db8::1",
                "segment": ["2001:db8:a::1", "2001:db8:b::1"],
            },
            "minimum-ttl": 200,
        }
    ]
    assert entries(doc, "sbfd", "blue") == [
        {
            "name": "E1",
            "source-address": "2001:db8::1",
            "echo": {},
            "srv6": {"source-address": "2001:db8::1", "segment": ["2001:db8:a::1"]},
            "transmit-interval": 100,
        }
    ]


def test_profiles_and_reflector():
    _, doc, res = convert(
        "bfd\n profile slow\n  transmit-interval 2000\n  minimum-ttl 10\n"
        " profile fast\n  detect-multiplier 3\n  echo-mode\n exit\n"
        " sbfd reflector source-address 2001:db8::1 discriminator 7 100-199\n"
        " peer 10.0.1.2 interface eth0\n  profile slow\n exit\nexit\n"
    )
    assert doc["frr-bfd:bfd"] == {
        "profile": [
            {"name": "slow", "transmit-interval": 2000, "minimum-ttl": 10},
            {"name": "fast", "echo": {"enabled": True}},
        ],
        "sbfd-reflector": [
            {"first-discriminator": 7, "last-discriminator": 7},
            {"first-discriminator": 100, "last-discriminator": 199},
        ],
    }
    assert entries(doc, "single-hop")[0]["profile"] == "slow"
    assert [n[2] for n in res.notes] == [bfd.REFLECTOR_SOURCE % "2001:db8::1"]


def test_section_joined_and_text_kept():
    section = {
        "frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": {"autonomous-system": 1}}]
    }
    new, doc, _ = convert(
        "!\nbfd\n peer 10.0.1.2 interface eth0\n !\n!\nrouter ospf\nexit\n",
        section=section,
    )
    assert new.startswith(IFACES + "!\nrouter ospf\nexit\n!\nyang-config json\n")
    assert vrf_entry(doc) == {
        "name": "default",
        "frr-bgp:bgp": {"autonomous-system": 1},
        "frr-bfd:bfd": {"single-hop": [{"address": "10.0.1.2", "interface": "eth0"}]},
    }


@pytest.mark.parametrize("body", ["{", "[]", "no json"])
def test_a_section_that_is_no_configuration_refuses_the_file(body):
    text = IFACES + "bfd\n peer 10.0.1.2\n exit\nexit\n!\n"
    line = text.count("\n") + 1
    new, res = bfd.convert_text(text + "yang-config json\n%s\n" % body)
    assert new is None
    assert [(r[0], r[2]) for r in res.refusals] == [(line, classic.SECTION_NOT_JSON)]


def test_section_written_by_hand_refuses_the_file():
    text = IFACES + (
        "bfd\n peer 10.0.1.2 interface eth0\nexit\n"
        'yang-config json\n{"frr-services:services": {}}\n'
    )
    new, res = bfd.convert_text(text)
    assert new is None
    assert [r[2] for r in res.refusals] == [bfd.SECTION_NOT_TREE]


def test_empty_block_leaves_the_text():
    new, _, res = convert("!\nbfd\n!\n", head="hostname r1\n")
    assert new == "hostname r1\n!\n"
    assert res.ok


def test_file_without_block_unchanged():
    new, res = bfd.convert_text(IFACES)
    assert new is None and res.ok


def test_block_ends_at_exit_and_spans_comments():
    _, doc, _ = convert(
        "bfd\n peer 10.0.1.2 interface eth0\n!\n peer 10.0.1.3 interface eth0\nexit\n"
    )
    assert [e["address"] for e in entries(doc, "single-hop")] == [
        "10.0.1.2",
        "10.0.1.3",
    ]


def test_removal_lines():
    _, doc, _ = convert(
        "bfd\n peer 10.0.1.2 interface eth0\n exit\n profile P\n exit\n"
        " no peer 10.0.1.2 interface eth0\n no profile P\n"
        " peer 10.0.1.3 interface eth0\nexit\n"
    )
    assert "frr-bfd:bfd" not in doc
    assert entries(doc, "single-hop") == [{"address": "10.0.1.3", "interface": "eth0"}]
