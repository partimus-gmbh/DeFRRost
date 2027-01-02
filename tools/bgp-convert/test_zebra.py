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


@pytest.mark.parametrize(
    "line,path,value",
    [
        (
            "ip import 20",
            ["rib", "kernel-table-import"],
            [{"afi-safi": "ipv4-unicast", "table-id": 20}],
        ),
        (
            "ipv6 import 11 distance 30",
            ["rib", "kernel-table-import"],
            [{"afi-safi": "ipv6-unicast", "table-id": 11, "distance": 30}],
        ),
    ],
)
def test_command_written_short(line, path, value):
    """vtysh took a keyword written as its start where no other keyword at
    its place starts so: a line of the configurations written so is its
    command."""
    head, section = converted("hostname r1\n%s\n!\n" % line)
    assert line not in head
    assert node_at(section[zebra.TOP], path) == value


@pytest.mark.parametrize(
    "line",
    [
        "router ospf",
        "ip route 10.0.0.0/8 blackhole",
        "ip import-check",
    ],
)
def test_other_commands_stay(line):
    "Another command whose keywords start a converted one's stays."
    assert zebra.convert_text("hostname r1\n%s\n!\n" % line) == (None, [])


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
    """debug zebra, the other lines of a VRF block and other daemons' lines
    stay: a file with none to move is left as it is."""
    text = (
        "hostname r1\ndebug zebra rib\nvrf red\n vni 100\n ip route 10.0.0.0/8 blackhole\n"
        "exit-vrf\nrouter bgp 65001\n bgp router-id 1.1.1.1\nexit\n!\n"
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


# (a setting of a VRF, the path of its node below the vrf entry's router, its value)
VRF_COMMANDS = [
    ("ip router-id 10.0.0.1", ["router-id"], "10.0.0.1"),
    ("router-id 10.0.0.1", ["router-id"], "10.0.0.1"),
    ("ipv6 router-id 2001:db8::1", ["ipv6-router-id"], "2001:db8::1"),
    (
        "ip protocol bgp route-map RM",
        ["install-filter", "ipv4", "protocol"],
        [{"name": "bgp", "route-map": "RM"}],
    ),
    ("ip protocol any route-map RM", ["install-filter", "ipv4", "all-protocols"], "RM"),
    (
        "ipv6 protocol ospf6 route-map RM",
        ["install-filter", "ipv6", "protocol"],
        [{"name": "ospf6", "route-map": "RM"}],
    ),
    (
        "ip nht static route-map RM",
        ["next-hop-tracking", "ipv4-filter", "protocol"],
        [{"name": "static", "route-map": "RM"}],
    ),
    (
        "ipv6 nht any route-map RM",
        ["next-hop-tracking", "ipv6-filter", "all-protocols"],
        "RM",
    ),
    (
        "ip nht resolve-via-default",
        ["next-hop-tracking", "ipv4-resolve-via-default"],
        True,
    ),
    (
        "no ipv6 nht resolve-via-default",
        ["next-hop-tracking", "ipv6-resolve-via-default"],
        False,
    ),
    ("mpls fec nexthop-resolution", ["mpls-fec-nexthop-resolution"], True),
    ("no mpls fec nexthop-resolution", ["mpls-fec-nexthop-resolution"], False),
]


def vrf_entries(section):
    "The vrf entries of a converted section: {name: entry}."
    return {entry["name"]: entry for entry in section.get("frr-vrf:vrf", [])}


def node_at(router, path):
    for word in path:
        router = router[word]
    return router


@pytest.mark.parametrize("line,path,value", VRF_COMMANDS)
def test_vrf_command_top_level(line, path, value):
    """A setting of a VRF at the top level is the default VRF's: it goes
    into the vrf entry default, made with only its name."""
    head, section = converted("hostname r1\n%s\n!\n" % line)
    assert line not in head
    assert list(vrf_entries(section)) == ["default"]
    entry = vrf_entries(section)["default"]
    assert set(entry) == {"name", zebra.TOP}
    assert node_at(entry[zebra.TOP], path) == value


@pytest.mark.parametrize("line,path,value", VRF_COMMANDS)
def test_vrf_command_in_vrf_block(line, path, value):
    """A setting in a VRF block goes into the vrf entry of the VRF, made with
    only its name. The block and its other lines stay."""
    text = "hostname r1\nvrf red\n %s\n ip route 10.0.0.0/8 blackhole\nexit-vrf\n!\n"
    head, section = converted(text % line)
    assert head.startswith(
        "hostname r1\nvrf red\n ip route 10.0.0.0/8 blackhole\nexit-vrf\n"
    ), head
    entry = vrf_entries(section)["red"]
    assert set(entry) == {"name", zebra.TOP}
    assert node_at(entry[zebra.TOP], path) == value


@pytest.mark.parametrize(
    "line,leaf",
    [
        ("ip router-id 10.0.0.1 vrf red", "router-id"),
        ("router-id 10.0.0.1 vrf red", "router-id"),
        ("ipv6 router-id 2001:db8::1 vrf red", "ipv6-router-id"),
    ],
)
def test_router_id_with_vrf(line, leaf):
    "A router ID that names its VRF at the top level goes into that vrf entry."
    head, section = converted("hostname r1\n%s\n!\n" % line)
    assert line not in head
    assert list(vrf_entries(section)) == ["red"]
    assert leaf in vrf_entries(section)["red"][zebra.TOP]


def test_vrf_settings_beside_router_wide():
    """The settings of two VRFs and the router wide ones: one router per
    vrf entry, and frr-router's router."""
    head, section = converted(
        "hostname r1\nip forwarding\nip router-id 10.0.0.1\nvrf red\n"
        " ip router-id 10.0.0.2\n ip protocol bgp route-map RM\nexit-vrf\n!\n"
    )
    assert section[zebra.TOP] == {"forwarding": {"ipv4": True}}
    assert vrf_entries(section)["default"][zebra.TOP] == {"router-id": "10.0.0.1"}
    assert vrf_entries(section)["red"][zebra.TOP] == {
        "router-id": "10.0.0.2",
        "install-filter": {"ipv4": {"protocol": [{"name": "bgp", "route-map": "RM"}]}},
    }


def test_into_the_vrf_entry_of_the_linux_vrf():
    """The section's vrf entry of the VRF takes the router, by its linux-vrf or by
    its name, with the rest of the section as it was."""
    section = {
        "frr-route-map:lib": {"route-map": [{"name": "RM"}]},
        "frr-vrf:vrf": [
            {
                "name": "T10",
                "linux-vrf": "red",
                "frr-bgp:bgp": {"autonomous-system": 1},
            },
            {"name": "blue", "frr-bgp:bgp": {"autonomous-system": 2}},
        ],
    }
    text = (
        "hostname r1\nvrf red\n ip router-id 10.0.0.1\nexit-vrf\nvrf blue\n"
        " ip router-id 10.0.0.2\nexit-vrf\n!\n"
        + conffile.DIVIDER
        + "\n"
        + json.dumps(section, indent=2)
        + "\n"
    )
    _, new = converted(text)
    assert list(vrf_entries(new)) == ["T10", "blue"]
    assert vrf_entries(new)["T10"][zebra.TOP] == {"router-id": "10.0.0.1"}
    assert vrf_entries(new)["blue"][zebra.TOP] == {"router-id": "10.0.0.2"}
    assert vrf_entries(new)["T10"]["frr-bgp:bgp"] == {"autonomous-system": 1}
    assert new["frr-route-map:lib"] == section["frr-route-map:lib"]


def test_vrf_settings_of_a_converted_file():
    """A file whose router wide settings are in its section already: the
    settings of its VRFs join them."""
    section = {"frr-router:router": {"forwarding": {"ipv4": True}}}
    text = (
        "hostname r1\nip router-id 10.0.0.1\n!\n"
        + conffile.DIVIDER
        + "\n"
        + json.dumps(section, indent=2)
        + "\n"
    )
    _, new = converted(text)
    assert new[zebra.TOP] == section[zebra.TOP]
    assert vrf_entries(new)["default"][zebra.TOP] == {"router-id": "10.0.0.1"}


def test_vrf_block_ends_with_exit():
    "A VRF block that ends with exit: the lines after it are the top level's."
    _, section = converted(
        "hostname r1\nvrf red\n ip router-id 10.0.0.2\nexit\nip forwarding\n"
        "ip router-id 10.0.0.1\n"
    )
    assert section[zebra.TOP] == {"forwarding": {"ipv4": True}}
    assert vrf_entries(section)["default"][zebra.TOP] == {"router-id": "10.0.0.1"}
    assert vrf_entries(section)["red"][zebra.TOP] == {"router-id": "10.0.0.2"}


def test_table_range_of_the_default_vrf_block():
    "ip table range in the default VRF's block is the router's table range."
    _, section = converted(
        "hostname r1\nvrf default\n ip table range 1000 2000\nexit-vrf\n"
    )
    assert section[zebra.TOP] == {
        "table-manager": {"range": {"start": 1000, "end": 2000}}
    }


@pytest.mark.parametrize(
    "text,reason",
    [
        (
            "hostname r1\nvrf a-vrf-of-16-char\n ip router-id 10.0.0.1\nexit-vrf\n",
            "VRF_NAME",
        ),
        ("hostname r1\nip router-id 10.0.0.1\nrouter-id 10.0.0.2\n", zebra.TWICE),
        (
            "hostname r1\nvrf red\n ip nht bgp route-map A\n ip nht bgp route-map B\nexit-vrf\n",
            "TWICE",
        ),
        (
            "hostname r1\nvrf red\n ip table range 1000 2000\nexit-vrf\n",
            "TABLE_RANGE",
        ),
        (
            "hostname r1\nvrf red\n ip router-id 10.0.0.1\nexit-vrf\n"
            + conffile.DIVIDER
            + '\n{"frr-vrf:vrf": [{"name": "red", "frr-router:router": {}}]}\n',
            "IN_SECTION",
        ),
    ],
)
def test_vrf_refused(text, reason):
    "A file with a VRF setting the vrf entry cannot take is left as it is."
    new, refusals = zebra.convert_text(text)
    assert new is None
    assert [r[2] for r in refusals] == [getattr(zebra, reason, reason)]
