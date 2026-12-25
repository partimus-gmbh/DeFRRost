# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The merge of one router's per-daemon files. No FRR, no daemon.

    python3 -m pytest -q tools/conf-merge
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffiles  # noqa: E402


def keys():
    return conffiles.yang_keys(
        [
            'module a { list l3vpn { key "name"; leaf name { type string; } '
            'container c { list route { key "prefix src-prefix"; leaf prefix '
            "{ type string; } } } } }",
            'module b { list route-map { key "name"; list entry { key "sequence"; } } }',
        ]
    )


def section(doc):
    return "yang-config json\n" + json.dumps(doc, indent=2) + "\n"


def test_keys_of_the_modules():
    assert keys()["l3vpn"] == {("name",)}
    assert keys()["route"] == {("prefix", "src-prefix")}
    assert keys()["entry"] == {("sequence",)}


def test_parts_follow_the_order_of_the_daemons_not_of_the_call():
    files = {
        "ospfd": "router ospf\n ospf router-id 1.1.1.1\n",
        "bgpd": "router bgp 65001\n",
        "zebra": "interface lo\n ip address 1.1.1.1/32\n",
    }
    out = conffiles.merge(files, keys())
    assert (
        out.index("interface lo") < out.index("router bgp") < out.index("router ospf")
    )


def test_an_interface_in_two_files_keeps_both_stanzas():
    files = {
        "zebra": "interface r1-eth0\n ip address 10.0.0.1/24\n",
        "ospfd": "interface r1-eth0\n ip ospf area 0\n",
    }
    out = conffiles.merge(files, keys())
    assert out.count("interface r1-eth0") == 2
    assert " ip address 10.0.0.1/24\n" in out and " ip ospf area 0\n" in out


def test_vty_and_debug_lines_of_each_file_stay():
    files = {
        "zebra": "debug zebra kernel\nline vty\n exec-timeout 0 0\n",
        "bgpd": "debug bgp zebra\nline vty\n",
    }
    out = conffiles.merge(files, keys())
    assert "debug zebra kernel" in out and "debug bgp zebra" in out
    assert out.count("line vty") == 2


def test_a_global_line_of_two_files_is_kept_once():
    files = {
        "zebra": "hostname r1\npassword zebra\n",
        "bgpd": "hostname r1\npassword zebra\n",
    }
    out = conffiles.merge(files, keys())
    assert out.count("hostname r1") == 1 and out.count("password zebra") == 1


def test_a_global_line_with_two_values_refuses():
    files = {"zebra": "password zebra\n", "ospfd": "password 1\n"}
    with pytest.raises(conffiles.Refused, match="password"):
        conffiles.merge(files, keys())


def test_a_file_of_comments_only_leaves_no_part():
    files = {"zebra": "interface lo\n", "bgpd": "! nothing\n!\n\n"}
    assert conffiles.merge(files, keys()) == "interface lo\n"
    assert conffiles.merge({"bgpd": "!\n! BGP in zebra.conf\n"}, keys()) is None


def test_the_end_of_read_lines_behind_a_part_go():
    files = {
        "zebra": "interface lo\n ip address 1.1.1.1/32\nexit\n!\nend\n",
        "ospfd": "router ospf\nexit\n",
    }
    out = conffiles.merge(files, keys())
    assert out == "interface lo\n ip address 1.1.1.1/32\n!\nrouter ospf\n"


def test_an_exit_inside_a_part_stays():
    files = {"zebra": "interface lo\nexit\ninterface r1-eth0\n"}
    assert conffiles.merge(files, keys()) == "interface lo\nexit\ninterface r1-eth0\n"


def test_sections_become_one_section_at_the_end():
    files = {
        "zebra": "interface lo\n!\n" + section({"m:a": {"x": 1}}),
        "bgpd": "!\n" + section({"m:b": {"y": 2}}),
        "ospfd": "router ospf\n",
    }
    out = conffiles.merge(files, keys())
    text, doc = conffiles.split_file(out)
    assert out.count("yang-config json") == 1
    assert "router ospf" in text
    assert doc == {"m:a": {"x": 1}, "m:b": {"y": 2}}


def test_one_section_is_kept_as_written():
    raw = 'yang-config json\n{\n    "m:a": {"x": 1}\n}\n'
    out = conffiles.merge({"zebra": "interface lo\n" + raw}, keys())
    assert out == "interface lo\n!\n" + raw


def test_list_entries_of_two_sections_merge_by_their_key():
    a = {
        "s:services": {
            "l3vpn": [{"name": "default", "a:x": {"route": [{"prefix": "1/8"}]}}]
        }
    }
    b = {
        "s:services": {
            "l3vpn": [
                {"name": "default", "a:x": {"route": [{"prefix": "2/8"}]}, "b:y": {}},
                {"name": "red"},
            ]
        }
    }
    doc = conffiles.merge_sections([a, b], keys())
    l3vpn = doc["s:services"]["l3vpn"]
    assert [e["name"] for e in l3vpn] == ["default", "red"]
    assert [r["prefix"] for r in l3vpn[0]["a:x"]["route"]] == ["1/8", "2/8"]
    assert "b:y" in l3vpn[0]


def test_a_leaf_two_sections_set_differently_refuses():
    with pytest.raises(conffiles.Refused, match="/m:a/x"):
        conffiles.merge_sections([{"m:a": {"x": 1}}, {"m:a": {"x": 2}}], keys())
    assert conffiles.merge_sections([{"m:a": {"x": 1}}, {"m:a": {"x": 1}}], keys()) == {
        "m:a": {"x": 1}
    }


def test_a_list_whose_key_is_not_known_refuses():
    with pytest.raises(conffiles.Refused, match="key"):
        conffiles.merge_sections(
            [{"m:a": {"u": [{"k": 1}]}}, {"m:a": {"u": [{"k": 2}]}}], keys()
        )


def test_comments_behind_a_section_are_allowed_lines_are_not():
    lines, doc = conffiles.split_file("a\nyang-config json\n{}\n!\n")
    assert lines == ["a"] and doc == {}
    with pytest.raises(conffiles.Refused, match="behind"):
        conffiles.split_file("yang-config json\n{}\ninterface lo\n")


def test_a_replacing_section_refuses():
    with pytest.raises(conffiles.Refused, match="replaces"):
        conffiles.split_file("yang-config json replace\n{}\n")


def test_a_daemon_with_no_place_refuses():
    with pytest.raises(conffiles.Refused, match="no place"):
        conffiles.merge({"snmpd": "x\n"}, keys())


def test_the_notes_of_the_sections_move_in_front_of_the_merged_one():
    files = {
        "zebra": "!\ninterface lo\n!\n! BGP is the tree below.\n!\n"
        + section({"m:a": {}}),
        "bgpd": "! BGP is the tree below.\n" + section({"m:b": {}}),
        "ospfd": "!\nrouter ospf\n!\n",
    }
    out = conffiles.merge(files, keys())
    assert out.startswith(
        "interface lo\n!\nrouter ospf\n!\n! BGP is the tree below.\n!\nyang-config json\n"
    )
