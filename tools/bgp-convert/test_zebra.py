# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of zebra.py: zebra's router wide classic commands to frr-router.
python3 -m pytest.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffile  # noqa: E402
import zebra  # noqa: E402


def converted(text):
    new, refusals = zebra.convert_text(text)
    assert refusals == []
    assert new is not None
    head, section = conffile.split_section(new)
    return head, section


@pytest.mark.parametrize(
    "line,path,value",
    [
        ("ip forwarding", ["forwarding", "ipv4"], True),
        ("no ip forwarding", ["forwarding", "ipv4"], False),
        ("ipv6 forwarding", ["forwarding", "ipv6"], True),
        ("no ipv6 forwarding", ["forwarding", "ipv6"], False),
        ("zebra work-queue 20", ["rib", "work-queue-hold-time"], 20),
        ("zebra zapi-packets 100", ["rib", "zapi-packets"], 100),
        ("zebra dplane limit 300", ["rib", "dataplane-queue-limit"], 300),
        ("zebra route-map delay-timer 0", ["rib", "route-map-delay"], 0),
        ("allow-external-route-update", ["rib", "allow-external-route-update"], True),
        ("no zebra nexthop resolve-via-backup", ["rib", "resolve-via-backup"], False),
        ("pbr nexthop-resolve", ["rib", "pbr-nexthop-resolve"], True),
        ("zebra on-rib-process script s1", ["rib", "on-rib-process-script"], "s1"),
        ("no zebra nexthop kernel enable", ["nexthop-group", "kernel-install"], False),
        ("zebra nexthop proto only", ["nexthop-group", "protocol-only"], True),
        ("zebra nexthop-group keep 30", ["nexthop-group", "keep-time"], 30),
        (
            "zebra nexthop-group resilience buckets 64 idle-timer 120 unbalanced-timer 300",
            ["nexthop-group", "resilience"],
            {"buckets": 64, "idle-timer": 120, "unbalanced-timer": 300},
        ),
        (
            "zebra kernel netlink batch-tx-buf 65536 61440",
            ["kernel", "netlink-batch"],
            {"size": 65536, "send-threshold": 61440},
        ),
        ("zebra protodown reason-bit 5", ["kernel", "protodown-reason-bit"], 5),
        (
            "ip table range 1000 2000",
            ["table-manager", "range"],
            {"start": 1000, "end": 2000},
        ),
        (
            "mpls label global-block 16000 17000",
            ["mpls", "global-label-block"],
            {"start": 16000, "end": 17000},
        ),
        (
            "mpls label dynamic-block 50000 60000",
            ["mpls", "dynamic-label-block"],
            {"start": 50000, "end": 60000},
        ),
        (
            "mpls lsp 100 10.0.0.2 implicit-null",
            ["mpls", "static-lsp"],
            [
                {
                    "in-label": 100,
                    "next-hop": [{"address": "10.0.0.2", "out-label": "implicit-null"}],
                }
            ],
        ),
        (
            "mpls label bind 10.1.0.0/24 300",
            ["mpls", "fec-binding"],
            [{"prefix": "10.1.0.0/24", "label": 300}],
        ),
        (
            "ip import-table 10 mrib distance 20 route-map RM",
            ["rib", "kernel-table-import"],
            [
                {
                    "afi-safi": "ipv4-multicast",
                    "table-id": 10,
                    "distance": 20,
                    "route-map": "RM",
                }
            ],
        ),
        (
            "ipv6 import-table 11",
            ["rib", "kernel-table-import"],
            [{"afi-safi": "ipv6-unicast", "table-id": 11}],
        ),
        (
            "fpm address 127.0.0.1 port 2621",
            ["fpm", "server"],
            {"address": "127.0.0.1", "port": 2621},
        ),
        ("no fpm use-next-hop-groups", ["fpm", "use-next-hop-groups"], False),
        ("no fpm use-route-replace", ["fpm", "use-route-replace"], False),
    ],
)
def test_command(line, path, value):
    "Each command leaves the text and is its node."
    head, section = converted("hostname r1\n%s\n!\n" % line)
    assert line not in head
    node = section[zebra.TOP]
    for word in path:
        node = node[word]
    assert node == value


def test_pseudowire_block():
    "A pseudowire block is an entry, its lines its leaves."
    head, section = converted(
        "hostname r1\npseudowire pw0\n neighbor 10.0.0.9\n"
        " mpls label local 300 remote 301\n control-word exclude\nexit\n!\n"
    )
    assert "pseudowire" not in head and "neighbor" not in head
    assert section[zebra.TOP]["mpls"]["pseudowire"] == [
        {
            "interface": "pw0",
            "neighbor": "10.0.0.9",
            "local-label": 300,
            "remote-label": 301,
            "control-word": False,
        }
    ]


def test_stays():
    """debug zebra, the settings of a VRF at the top level and in a VRF
    block, and other daemons' lines stay: a file with none to move is
    left as it is."""
    text = (
        "hostname r1\ndebug zebra rib\nip router-id 1.1.1.1\nip protocol bgp route-map RM\n"
        "ip nht resolve-via-default\nvrf red\n ip table range 1000 2000\nexit\n"
        "router bgp 65001\n bgp router-id 1.1.1.1\nexit\n!\n"
    )
    assert zebra.convert_text(text) == (None, [])
    head, _ = converted(text + "ip forwarding\n")
    assert head.startswith(text.rstrip("!\n"))


def test_lines_kept_byte_for_byte():
    """The lines that stay keep their bytes: the "!" lines inside a block
    and a pair of "!" lines that was there before. Only the "!" a moved
    line leaves beside another "!" goes."""
    kept = (
        "hostname r1\n!\nmpls ldp\n address-family ipv4\n  !\n !\n"
        " address-family ipv6\n  !\nexit\n!\n!\nrouter bgp 1\nexit\n"
    )
    text = kept.replace("hostname r1\n!\n", "hostname r1\n!\nip forwarding\n!\n")
    new, refusals = zebra.convert_text(text)
    assert refusals == []
    assert new.startswith(kept + zebra.NOTE), new


def test_section_kept_byte_for_byte():
    "A file with a section keeps it as it is and gets the member last."
    section = '{\n  "frr-route-map:lib": {"route-map": [{"name": "RM"}]}\n}\n'
    text = "hostname r1\nip forwarding\n!\n" + conffile.DIVIDER + "\n" + section
    new, refusals = zebra.convert_text(text)
    assert refusals == []
    assert '  "frr-route-map:lib": {"route-map": [{"name": "RM"}]},\n' in new
    data = json.loads(new.split(conffile.DIVIDER + "\n")[1])
    assert data[zebra.TOP] == {"forwarding": {"ipv4": True}}
    assert list(data) == ["frr-route-map:lib", zebra.TOP]


@pytest.mark.parametrize(
    "text,reason",
    [
        ("hostname r1\nptm-enable\n", zebra.NO_NODE),
        ("hostname r1\nip forwarding\nno ip forwarding\n", zebra.TWICE),
        ("hostname r1\npseudowire pw0\n bogus line\nexit\n", zebra.NO_NODE),
        (
            "hostname r1\nip forwarding\n"
            + conffile.DIVIDER
            + '\n{"frr-router:router": {"rib": {}}}\n',
            zebra.IN_SECTION,
        ),
    ],
)
def test_refused(text, reason):
    "A file with a command frr-router cannot take is left as it is."
    new, refusals = zebra.convert_text(text)
    assert new is None
    assert [r[2] for r in refusals] == [reason]
