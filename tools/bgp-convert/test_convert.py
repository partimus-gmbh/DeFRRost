# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The converter's own tests: classic text in, model data or a refusal out.
No FRR, no daemon.

    python3 -m pytest -q tools/bgp-convert/test_convert.py
"""

import glob
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import classic  # noqa: E402
import conffile  # noqa: E402
import convert  # noqa: E402
import model  # noqa: E402


def doc_of(text):
    new, fres = conffile.convert_text(text)
    assert fres.refusals == [], fres.refusals
    assert new is not None
    return json.loads(new.split("\nyang-config json\n", 1)[1])


def refusals(text):
    new, fres = conffile.convert_text(text)
    assert new is None
    return [
        (lineno, line, reason)
        for lineno, line, reason, follows in fres.refusals
        if not follows
    ]


def vrf_entry(doc, name):
    """The bgp of the vrf entry name in a document."""
    entries = [e for e in doc["frr-vrf:vrf"] if e["name"] == name]
    assert len(entries) == 1, doc
    return entries[0]["frr-bgp:bgp"]


def bgp(text):
    """The base instance: the bgp of vrf default."""
    return vrf_entry(doc_of(text), "default")


def top(text):
    """The top container: views and all-instances."""
    return doc_of(text)["frr-bgp:bgp"]


# ------------------------------------------------------------ the file


def test_file_keeps_other_daemons_text_and_appends_the_section():
    text = (
        "frr defaults traditional\n"
        "hostname r1\n"
        "interface r1-eth0\n"
        " ip address 10.0.0.1/24\n"
        "!\n"
        "router bgp 65001\n"
        " bgp router-id 10.0.0.1\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor 10.0.0.2 remote-as external\n"
        "!\n"
        "line vty\n"
    )
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    expected_doc = {
        "frr-vrf:vrf": [
            {
                "name": "default",
                "frr-bgp:bgp": {
                    "autonomous-system": 65001,
                    "router-id": "10.0.0.1",
                    "ebgp-requires-policy": False,
                    "neighbor": [{"address": "10.0.0.2", "remote-as": "external"}],
                },
            }
        ]
    }
    assert new == (
        "hostname r1\n"
        "interface r1-eth0\n"
        " ip address 10.0.0.1/24\n"
        "!\n"
        "line vty\n"
        "!\n"
        "! BGP is the tree below (bgpd --model).\n"
        "!\n"
        "yang-config json\n" + json.dumps(expected_doc, indent=2) + "\n"
    )


def test_the_profile_of_defaults_becomes_the_leaf():
    "frr defaults datacenter is the leaf of the section, frr version goes."
    text = (
        "frr version 9.1\n"
        "frr defaults datacenter\n"
        "hostname r1\n"
        "router bgp 65001\n"
        " neighbor 10.0.0.2 remote-as external\n"
    )
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    head, doc = conffile.split_section(new)
    assert "frr " not in head, head
    assert doc["frr-defaults:defaults"] == {"profile": "frr-defaults:datacenter"}
    assert any("1: frr version 9.1: dropped" in note for note in fres.notes)


def test_the_profile_traditional_is_dropped_with_a_note():
    text = "frr defaults traditional\nrouter bgp 65001\n"
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    head, doc = conffile.split_section(new)
    assert "frr " not in head, head
    assert "frr-defaults:defaults" not in doc
    assert any("1: frr defaults traditional: dropped" in note for note in fres.notes)


def test_the_last_profile_line_decides():
    "As in the daemons that took the lines, the last frr defaults line wins."
    text = "frr defaults datacenter\nfrr defaults traditional\nrouter bgp 65001\n"
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    head, doc = conffile.split_section(new)
    assert "frr " not in head, head
    assert "frr-defaults:defaults" not in doc
    text = "frr defaults traditional\nfrr defaults datacenter\nrouter bgp 65001\n"
    _, doc = conffile.split_section(conffile.convert_text(text)[0])
    assert doc["frr-defaults:defaults"] == {"profile": "frr-defaults:datacenter"}


def test_the_frr_lines_of_a_file_without_bgp_are_converted():
    "No daemon takes the frr lines: a file without BGP loses them as well."
    text = (
        "frr version 9.1\n"
        "frr defaults datacenter\n"
        "hostname r1\n"
        "interface eth0\n"
        " ip address 10.0.0.1/24\n"
    )
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert new is not None
    head, doc = conffile.split_section(new)
    assert head.startswith("hostname r1\ninterface eth0\n ip address 10.0.0.1/24\n")
    assert "frr " not in head, head
    assert doc == {"frr-defaults:defaults": {"profile": "frr-defaults:datacenter"}}
    assert any("1: frr version 9.1: dropped" in note for note in fres.notes)

    new, fres = conffile.convert_text("frr defaults traditional\nhostname r1\n")
    assert fres.refusals == []
    assert new == "hostname r1\n"
    assert any("1: frr defaults traditional: dropped" in n for n in fres.notes)

    new, fres = conffile.convert_text("frr defaults bogus\nhostname r1\n")
    assert new is None
    assert [r[1] for r in fres.refusals] == ["frr defaults bogus"]


TRADITIONAL = {"frr-defaults:defaults": {"profile": "frr-defaults:traditional"}}
DATACENTER = {"frr-defaults:defaults": {"profile": "frr-defaults:datacenter"}}


def test_a_section_with_the_profile_joins_the_bgp():
    "The leaf of a section is kept beside the BGP, not refused."
    text = conffile.with_section("router bgp 65001\n", DATACENTER)
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    _, doc = conffile.split_section(new)
    assert doc["frr-defaults:defaults"] == DATACENTER["frr-defaults:defaults"]
    assert "frr-vrf:vrf" in doc


def test_the_section_is_the_later_word_on_the_profile():
    """The section follows every line of the file: its leaf wins over an
    frr defaults line, with a note for a line that said otherwise."""
    for head in (
        "frr defaults datacenter\nrouter bgp 65001\n",
        "frr defaults datacenter\nhostname r1\n",
    ):
        new, fres = conffile.convert_text(conffile.with_section(head, TRADITIONAL))
        assert fres.refusals == []
        text, doc = conffile.split_section(new)
        assert "frr " not in text, text
        assert doc["frr-defaults:defaults"] == TRADITIONAL["frr-defaults:defaults"]
        assert any(
            "1: frr defaults datacenter: dropped" in note for note in fres.notes
        ), fres.notes
    head = "frr defaults traditional\nrouter bgp 65001\n"
    new, fres = conffile.convert_text(conffile.with_section(head, DATACENTER))
    assert fres.refusals == []
    _, doc = conffile.split_section(new)
    assert doc["frr-defaults:defaults"] == DATACENTER["frr-defaults:defaults"]


def test_an_empty_defaults_container_leaves_the_profile_line():
    """A defaults container without the leaf sets no profile: the frr
    defaults line of the file keeps choosing, with and without BGP."""
    for head in (
        "frr defaults datacenter\nrouter bgp 65001\n",
        "frr defaults datacenter\nhostname r1\n",
    ):
        text = conffile.with_section(head, {"frr-defaults:defaults": {}})
        new, fres = conffile.convert_text(text)
        assert fres.refusals == []
        _, doc = conffile.split_section(new)
        assert doc["frr-defaults:defaults"] == DATACENTER["frr-defaults:defaults"]


def test_an_empty_section_is_no_configuration():
    """A section with nothing after its divider is an empty configuration,
    as mgmtd takes it: the file converts."""
    for head in ("hostname r1\n", "frr defaults datacenter\nhostname r1\n"):
        new, fres = conffile.convert_text(head + "yang-config json\n")
        assert fres.refusals == []
        if "frr " in head:
            _, doc = conffile.split_section(new)
            assert doc == DATACENTER
        else:
            assert new is None
    new, fres = conffile.convert_text("router bgp 65001\nyang-config json\n \n")
    assert fres.refusals == []
    assert "frr-vrf:vrf" in conffile.split_section(new)[1]


def test_a_section_that_is_no_json_is_refused():
    """A section that is no JSON object is no configuration: the file is
    refused, the run goes on."""
    for body in ("{\n", "[]\n", "null\n"):
        for head in ("hostname r1\n", "frr defaults datacenter\n", "router bgp 1\n"):
            new, fres = conffile.convert_text(head + "yang-config json\n" + body)
            assert new is None, (head, body)
            assert [r[1:3] for r in fres.refusals] == [
                (conffile.DIVIDER, conffile.SECTION_NOT_JSON)
            ], (head, body, fres.refusals)


def test_a_file_without_bgp_or_frr_lines_is_left_alone():
    new, fres = conffile.convert_text("hostname r1\n!\n!\n")
    assert new is None
    assert fres.refusals == []


@pytest.mark.parametrize("line", ["evpn mh redirect-off", "no evpn mh redirect-off"])
@pytest.mark.parametrize("bgp", ["", "router bgp 65001\n bgp router-id 10.0.0.1\n"])
def test_redirect_off_is_dropped_with_a_note(bgp, line):
    """zebra has no such command, the other evpn mh lines stay, with BGP in
    the file, right after its lines, and without."""
    text = "hostname r1\n%s%s\nevpn mh startup-delay 1\n" % (bgp, line)
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    head = conffile.split_section(new)[0]
    assert head.startswith("hostname r1\nevpn mh startup-delay 1\n"), head
    assert "redirect-off" not in new
    assert fres.notes[-1] == "%d: %s: %s" % (
        text.splitlines().index(line) + 1,
        line,
        classic.REDIRECT_OFF_NOTE,
    )


def test_redirect_off_leaves_a_file_with_a_section(tmp_path, monkeypatch, capsys):
    """The file command prints a file converted before without the line and
    otherwise byte for byte, and says what it dropped."""
    section = {"frr-vrf:vrf": [{"name": "default", "type": "underlay"}]}
    tail = "%s%s\n%s\n" % (
        conffile.SECTION_NOTE,
        conffile.DIVIDER,
        json.dumps(section, indent=2),
    )
    path = tmp_path / "frr.conf"
    path.write_text("evpn mh redirect-off\nevpn mh startup-delay 1\n" + tail)
    monkeypatch.setattr(sys, "argv", ["convert.py", "file", str(path)])
    assert convert.main() == 0
    out, err = capsys.readouterr()
    assert out == "evpn mh startup-delay 1\n" + tail
    assert err == "%s:1: evpn mh redirect-off: %s\n" % (
        path,
        classic.REDIRECT_OFF_NOTE,
    )


def test_an_unknown_profile_is_refused():
    new, fres = conffile.convert_text("frr defaults bogus\nrouter bgp 65001\n")
    assert new is None
    assert [r[1] for r in fres.refusals] == ["frr defaults bogus"]


def test_a_line_of_another_daemon_leaves_the_instance_without_exit():
    text = "router bgp 1\n neighbor 10.0.0.2 remote-as 2\ninterface eth0\n ip address 10.0.0.1/24\n"
    new, fres = conffile.convert_text(text)
    assert fres.refusals == []
    assert new.startswith("interface eth0\n ip address 10.0.0.1/24\n")


def test_a_list_of_bgp_after_an_instance_is_a_top_level_line():
    # vtysh takes a list line it cannot place in the instance at the top,
    # from the instance, from a family and from a refused block alike
    lists = (
        "bgp community-list standard C seq 5 permit 65001:1\n"
        "bgp extcommunity-list standard X seq 5 permit rt 65001:1\n"
        "bgp large-community-list standard L seq 5 permit 65001:1:1\n"
        "bgp as-path access-list A seq 5 permit ^65001$\n"
    )
    route_map = (
        "route-map M permit 10\n"
        " match community C\n"
        " match extcommunity X\n"
        " match large-community L\n"
        " match as-path A\n"
    )
    instance = (
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.2 route-map M in\n"
    )
    for opening in (
        instance + "!\n",
        instance + " address-family ipv4 unicast\n  network 10.1.0.0/24\n",
    ):
        doc = doc_of(opening + lists + route_map)
        policy = doc["frr-bgp-policy:bgp-policy"]
        assert sorted(policy) == [
            "as-path-list",
            "community-list",
            "extended-community-list",
            "large-community-list",
        ]
        (peer,) = vrf_entry(doc, "default")["neighbor"]
        assert peer["remote-as"] == 2
    new, fres = conffile.convert_text(
        "router bgp 1\n"
        " address-family l2vpn evpn\n"
        "  advertise-all-vni\n" + lists + "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
    )
    assert new is None
    assert [(n, f) for n, _, _, f in fres.refusals] == [(2, False), (3, True)]


def test_a_file_without_bgp_is_not_changed():
    new, fres = conffile.convert_text("hostname r1\ninterface eth0\n")
    assert new is None and fres.refusals == [] and not fres.has_bgp


def test_a_file_with_a_section_of_more_than_policy_is_refused():
    text = conffile.with_section("router bgp 1\n", {"frr-vrf:vrf": [{"name": "a"}]})
    assert refusals(text)[0][2] == conffile.SECTION_NOT_POLICY


def test_bgp_and_the_segments_join_the_services_of_the_section():
    vpls = {"vpls": [{"name": "a"}]}
    text = (
        "interface bond1\n"
        " evpn mh es-id 1\n"
        " evpn mh es-df-pref 5\n"
        "exit\n"
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        "exit\n"
        "interface bond1\n"
        " evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
        " evpn mh es-df-pref 6\n"
    )
    new, fres = conffile.convert_text(
        conffile.with_section(text, {"frr-services:services": vpls})
    )
    assert fres.refusals == []
    assert new.startswith("interface bond1\nexit\ninterface bond1\n!\n! BGP is")
    doc = conffile.split_section(new)[1]
    assert vrf_entry(doc, "default")["neighbor"][0]["remote-as"] == 2
    assert doc["frr-services:services"] == {
        "vpls": [{"name": "a"}],
        "ethernet-segment": [
            {
                "name": "bond1",
                "esi": "03:44:38:39:ff:ff:01:00:00:01",
                "interface": "bond1",
                "df-election": {"preference": 6},
            }
        ],
    }
    # the numbers are those of the file as it was
    assert fres.notes == ["3: evpn mh es-df-pref 5: dropped, line 10 replaces it"]


def test_bgp_joins_the_route_maps_and_lists_of_the_section():
    rmap = {"frr-route-map:lib": {"route-map": [{"name": "M"}]}}
    head = "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 route-map M in\n"
    new, fres = conffile.convert_text(conffile.with_section(head, rmap))
    assert fres.refusals == []
    assert new.count("yang-config json") == 1
    assert new.count("! BGP is the tree below") == 1
    assert "Route-maps and lists" not in new
    doc = json.loads(new.split("\nyang-config json\n")[1])
    assert doc["frr-route-map:lib"] == rmap["frr-route-map:lib"]
    assert "frr-vrf:vrf" in doc


def test_a_section_and_its_note_split_off_the_text_they_were_added_to():
    rmap = {"frr-route-map:lib": {"route-map": [{"name": "M"}]}}
    for text in ("hostname r1\n", "hostname r1\n!\n", ""):
        head, doc = conffile.split_section(conffile.with_section(text, rmap))
        assert doc == rmap
        assert conffile.with_section(head, rmap) == conffile.with_section(text, rmap)


# ------------------------------------------------------------ instances


def test_one_function_places_each_kind_of_instance():
    doc = {}
    model.place_instance(doc, "vrf", "blue", {"autonomous-system": 3})
    model.place_instance(doc, "view", "v", {"autonomous-system": 2})
    model.place_instance(doc, "base", None, {"autonomous-system": 1})
    assert doc == {
        "frr-bgp:bgp": {
            "view": [{"name": "v", "autonomous-system": 2}],
        },
        "frr-vrf:vrf": [
            {"name": "default", "frr-bgp:bgp": {"autonomous-system": 1}},
            {"name": "blue", "frr-bgp:bgp": {"autonomous-system": 3}},
        ],
    }


def test_vrf_and_view_instances():
    doc = doc_of(
        "router bgp 65001 vrf blue\n neighbor 10.1.0.2 remote-as internal\nexit\n"
        "router bgp 65002 view v1\n neighbor 10.2.0.2 remote-as 1\nexit\n"
        "router bgp 65003 vrf default\n bgp router-id 1.1.1.1\n"
    )
    assert doc["frr-vrf:vrf"][1:] == [
        {
            "name": "blue",
            "frr-bgp:bgp": {
                "autonomous-system": 65001,
                "neighbor": [{"address": "10.1.0.2", "remote-as": "internal"}],
            },
        }
    ]
    assert vrf_entry(doc, "default")["autonomous-system"] == 65003
    assert "autonomous-system" not in doc["frr-bgp:bgp"]
    assert doc["frr-bgp:bgp"]["view"][0]["name"] == "v1"


def test_an_instance_entered_twice_is_one_instance():
    b = bgp(
        "router bgp 1\n bgp router-id 1.1.1.1\n!\nrouter bgp\n neighbor 10.0.0.2 remote-as 2\n"
    )
    assert b["router-id"] == "1.1.1.1" and len(b["neighbor"]) == 1


def test_dot_notation():
    b = bgp("router bgp 0.65000 as-notation dot+\n neighbor 10.0.0.2 remote-as 1.10\n")
    assert b["autonomous-system"] == 65000 and b["as-notation"] == "dot-plus"
    assert b["neighbor"][0]["remote-as"] == 65546


def test_instance_settings():
    b = bgp(
        "router bgp 1\n"
        " timers bgp 3 9\n"
        " no bgp network import-check\n"
        " bgp bestpath as-path multipath-relax\n"
        " bgp graceful-restart\n"
        " bgp graceful-restart restart-time 30\n"
        " bgp confederation identifier 100\n"
        " bgp confederation peers 2 3\n"
        " bgp cluster-id 10.0.0.9\n"
        " no bgp client-to-client reflection\n"
    )
    assert b["neighbor-defaults"]["timers"] == {"keepalive": 3, "holdtime": 9}
    assert b["network-requires-rib-route"] is False
    assert b["best-path"]["multipath"] == {"allow-different-neighbor-as": True}
    assert b["graceful-restart"] == {"mode": "restarter", "restart-time": 30}
    assert b["confederation"] == {"identifier": 100, "member-as": [2, 3]}
    assert b["route-reflection"] == {
        "cluster-id": "10.0.0.9",
        "client-to-client": False,
    }


def test_the_instance_settings_a_model_bgpd_builds():
    b = bgp(
        "router bgp 1\n"
        " advertisement-delay 20\n"
        " use-underlays-nexthop-weight\n"
        " bgp suppress-fib-pending 50\n"
        " bgp default-originate set-only-unconditional\n"
        " bgp long-lived-graceful-restart stale-time 10\n"
        " address-family ipv6 unicast\n"
        "  nexthop prefer-global\n"
    )
    assert b["advertisement-delay"] == 20
    assert b["use-underlay-next-hop-weight"] is True
    assert b["advertise-after-fib-install"] is True
    assert b["advertise-after-fib-install-delay"] == 50
    assert b["default-originate"] == {"set-only-route-map": "unconditional"}
    assert b["graceful-restart"] == {"long-lived-stale-time": 10}
    assert b["address-family"]["ipv6-unicast"] == {"prefer-global-next-hop": True}
    assert refusals(
        "router bgp 1\n address-family ipv4 unicast\n  nexthop prefer-global\n"
    ) == [(3, "nexthop prefer-global", "nexthop prefer-global in family ipv4-unicast")]


def test_the_retention_of_vpn_routes():
    for line, value in (
        ("bgp retain route-target all", True),
        ("no bgp retain route-target all", False),
    ):
        b = bgp("router bgp 1\n address-family ipv6 vpn\n  %s\n" % line)
        assert b["address-family"]["ipv6-vpn"] == {"retain-all-vpn-routes": value}
    assert refusals(
        "router bgp 1\n address-family ipv4 unicast\n  bgp retain route-target all\n"
    ) == [
        (
            3,
            "bgp retain route-target all",
            "bgp retain route-target all in family ipv4-unicast",
        )
    ]


def test_the_install_interfaces_of_flowspec():
    b = bgp(
        "router bgp 1\n"
        " address-family ipv4 flowspec\n"
        "  local-install eth0\n"
        "  local-install eth1\n"
        "  local-install eth0\n"
        " exit-address-family\n"
        " address-family ipv6 flowspec\n"
        "  local-install eth2\n"
        " exit-address-family\n"
    )
    assert b["address-family"]["ipv4-flowspec"] == {
        "install-interface": ["eth0", "eth1"]
    }
    assert b["address-family"]["ipv6-flowspec"] == {"install-interface": ["eth2"]}
    assert refusals(
        "router bgp 1\n address-family ipv4 unicast\n  local-install eth0\n"
    ) == [(3, "local-install eth0", "local-install eth0 in family ipv4-unicast")]


def test_the_mrt_dumps():
    t = top(
        "dump bgp all-et /var/log/all-%H 1h30m\n"
        "dump bgp updates upd.mrt 600\n"
        "dump bgp updates-et upd2.mrt\n"
        "dump bgp routes-mrt rib.mrt\n"
    )
    assert t["all-instances"]["mrt-dump"] == {
        "all-messages": {
            "path": "/var/log/all-%H",
            "interval": 5400,
            "extended-timestamp": True,
        },
        "updates": {"path": "upd2.mrt", "extended-timestamp": True},
        "routing-table": {"path": "rib.mrt"},
    }
    assert top("dump bgp all a.mrt 90m\n")["all-instances"]["mrt-dump"] == {
        "all-messages": {"path": "a.mrt", "interval": 5400}
    }
    assert refusals("dump bgp all a.mrt 1x\n") == [
        (1, "dump bgp all a.mrt 1x", "malformed MRT dump interval 1x")
    ]


def test_the_bgp_fabric_topology_of_link_state():
    for line, value in (
        ("distribute bgp-fabric-link-state", {"enabled": True}),
        (
            "distribute bgp-fabric-link-state instance-id 100",
            {"enabled": True, "instance-id": "100"},
        ),
        (
            "distribute bgp-fabric-link-state instance-id 18446744073709551615",
            {"enabled": True, "instance-id": "18446744073709551615"},
        ),
        ("no distribute bgp-fabric-link-state", {"enabled": False}),
        ("no distribute bgp-fabric-link-state instance-id 100", {"enabled": False}),
    ):
        b = bgp("router bgp 1\n address-family link-state link-state\n  %s\n" % line)
        assert b["address-family"]["link-state"] == {
            "distribute-fabric-topology": value
        }
    assert refusals(
        "router bgp 1\n address-family ipv4 unicast\n  distribute bgp-fabric-link-state\n"
    ) == [
        (
            3,
            "distribute bgp-fabric-link-state",
            "distribute bgp-fabric-link-state in family ipv4-unicast",
        )
    ]
    assert refusals(
        "router bgp 1\n address-family link-state link-state\n"
        "  distribute bgp-fabric-link-state instance-id 18446744073709551616\n"
    ) == [
        (
            3,
            "distribute bgp-fabric-link-state instance-id 18446744073709551616",
            "18446744073709551616 is not a number in 0..18446744073709551615",
        )
    ]


def test_the_shutdown_of_an_instance():
    b = bgp("router bgp 1\n bgp shutdown message going down now\n")
    assert b["admin-state"] == "disable"
    assert b["shutdown-message"] == "going down now"
    b = bgp("router bgp 1\n bgp shutdown no-notify\n")
    assert b["admin-state"] == "disable"
    assert b["shutdown-sends-notification"] is False


def test_graceful_restart_without_end_of_rib():
    b = bgp("router bgp 1\n bgp graceful-restart disable-eor\n")
    assert b["graceful-restart"] == {"send-end-of-rib": False}


def test_a_keyword_written_short_is_the_keyword():
    # vtysh takes the start of a keyword that no other keyword starts with
    b = bgp(
        "router bgp 1\n"
        " bgp long-lived stale-time 10\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.2 shut\n"
    )
    assert b["graceful-restart"] == {"long-lived-stale-time": 10}
    assert b["neighbor"][0]["admin-state"] == "disable"


def test_suppress_fib_pending_with_a_delay_for_all_instances_turns_it_on():
    b = top("bgp suppress-fib-pending 50\nrouter bgp 1\n")
    assert b["all-instances"] == {
        "advertise-after-fib-install": True,
        "advertise-after-fib-install-delay": 50,
    }


def test_top_level_bgpd_lines_are_all_instances():
    b = top(
        "bgp send-extra-data zebra\n"
        "bgp input-queue-limit 100\n"
        "interface eth0\n"
        " ip address 10.0.0.1/24\n"
        " mpls bgp forwarding\n"
        "router bgp 1\n"
    )
    assert b["all-instances"] == {
        "send-extra-data-to-zebra": True,
        "input-queue-limit": 100,
        "interface": [{"name": "eth0", "mpls-forwarding": True}],
    }


# ------------------------------------------------------- families a peer is in


def test_default_family_needs_no_leaf():
    b = bgp(
        "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n address-family ipv4 unicast\n"
        "  neighbor 10.0.0.2 activate\n"
    )
    assert b["neighbor"] == [{"address": "10.0.0.2", "remote-as": 2}]


def test_no_default_ipv4_unicast_and_activate():
    b = bgp(
        "router bgp 1\n"
        " no bgp default ipv4-unicast\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.3 remote-as 3\n"
        " address-family ipv4 unicast\n"
        "  neighbor 10.0.0.2 activate\n"
        " exit-address-family\n"
        " address-family ipv6 unicast\n"
        "  neighbor 10.0.0.3 activate\n"
    )
    assert b["neighbor-defaults"] == {
        "address-family": {"ipv4-unicast": {"admin-state": "disable"}}
    }
    assert b["neighbor"][0]["address-family"] == {
        "ipv4-unicast": {"admin-state": "enable"}
    }
    assert b["neighbor"][1]["address-family"] == {
        "ipv6-unicast": {"admin-state": "enable"}
    }


def test_a_neighbor_made_before_the_default_changes_keeps_its_families():
    b = bgp(
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " no bgp default ipv4-unicast\n"
        " neighbor 10.0.0.3 remote-as 3\n"
    )
    first, second = b["neighbor"]
    assert first["address-family"] == {"ipv4-unicast": {"admin-state": "enable"}}
    assert "address-family" not in second


def test_a_member_takes_its_groups_families_at_the_bind():
    b = bgp(
        "router bgp 1\n"
        " no bgp default ipv4-unicast\n"
        " neighbor PG peer-group\n"
        " neighbor PG remote-as external\n"
        " neighbor 10.0.0.2 peer-group PG\n"
        " address-family ipv6 unicast\n"
        "  neighbor PG activate\n"
    )
    assert b["group"] == [
        {
            "name": "PG",
            "remote-as": "external",
            "address-family": {"ipv6-unicast": {"admin-state": "enable"}},
        }
    ]
    assert b["neighbor"] == [{"address": "10.0.0.2", "group": "PG"}]


def test_a_bind_leaves_the_families_the_group_is_not_in():
    b = bgp(
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " address-family ipv6 unicast\n"
        "  neighbor 10.0.0.2 activate\n"
        " exit-address-family\n"
        " neighbor PG peer-group\n"
        " neighbor 10.0.0.2 peer-group PG\n"
    )
    assert b["neighbor"] == [{"address": "10.0.0.2", "group": "PG", "remote-as": 2}]


def test_a_member_in_a_family_its_group_is_not_in():
    b = bgp(
        "router bgp 1\n"
        " neighbor PG peer-group\n"
        " neighbor 10.0.0.2 peer-group PG\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " address-family ipv4 unicast\n"
        "  no neighbor 10.0.0.2 activate\n"
        " address-family ipv6 unicast\n"
        "  neighbor 10.0.0.2 activate\n"
    )
    assert b["neighbor"][0]["address-family"] == {
        "ipv4-unicast": {"admin-state": "disable"},
        "ipv6-unicast": {"admin-state": "enable"},
    }


def test_interface_neighbor():
    b = bgp(
        "router bgp 1\n"
        " neighbor PG peer-group\n"
        " neighbor PG remote-as external\n"
        " neighbor eth0 interface v6only peer-group PG\n"
        " neighbor eth1 interface remote-as internal\n"
    )
    assert b["interface-neighbor"] == [
        {"interface": "eth0", "group": "PG", "ipv6-only": True},
        {"interface": "eth1", "remote-as": "internal"},
    ]


# ---------------------------------------------------------- neighbor settings


def test_session_settings():
    b = bgp(
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.2 timers 3 10\n"
        " neighbor 10.0.0.2 timers connect 1\n"
        " neighbor 10.0.0.2 ebgp-multihop\n"
        " neighbor 10.0.0.2 update-source lo\n"
        " neighbor 10.0.0.2 bfd profile slow\n"
        " neighbor 10.0.0.2 local-as 9 no-prepend replace-as\n"
        " neighbor 10.0.0.2 passive\n"
        " neighbor 10.0.0.2 description to r2\n"
        " no neighbor 10.0.0.2 capability fqdn\n"
    )
    n = b["neighbor"][0]
    assert n["timers"] == {"keepalive": 3, "holdtime": 10, "connect-retry": 1}
    assert n["ebgp-multihop"] == 255
    assert n["transport"] == {"source-interface": "lo", "passive-mode": True}
    assert n["bfd"] == {"enabled": True, "profile": "slow"}
    assert n["local-as"] == {
        "as-number": 9,
        "prepend-on-receive": False,
        "prepend-instance-as-on-send": False,
        "dual-as": False,
    }
    assert n["description"] == "to r2"
    assert n["capability"] == {"hostname": False}


def test_a_local_as_line_states_the_whole_setting():
    """A later local-as line takes back the options an earlier one set,
    as the classic command did."""
    b = bgp(
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.2 local-as 9 no-prepend replace-as dual-as\n"
        " neighbor 10.0.0.2 local-as 9\n"
    )
    assert b["neighbor"][0]["local-as"] == {
        "as-number": 9,
        "prepend-on-receive": True,
        "prepend-instance-as-on-send": True,
        "dual-as": False,
    }


def test_the_neighbor_settings_a_model_bgpd_builds():
    b = bgp(
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.2 disable-link-bw-encoding-ieee\n"
        " neighbor 10.0.0.2 local-link-id 101\n"
        " address-family ipv4 unicast\n"
        "  neighbor 10.0.0.2 soo 65000:1\n"
        "  neighbor 10.0.0.2 send-community extended rpki\n"
        " address-family ipv6 vpn\n"
        "  neighbor 10.0.0.2 soo 192.0.2.1:7\n"
    )
    n = b["neighbor"][0]
    assert n["link-bandwidth-encoding"] == "uint32"
    assert n["link-state-local-link-id"] == 101
    assert n["address-family"]["ipv4-unicast"] == {
        "site-of-origin": {"as2": {"global-admin": 65000, "local-admin": 1}},
        "send-community": {"extended-rpki": True},
    }
    assert n["address-family"]["ipv6-vpn"]["site-of-origin"] == {
        "ipv4": {"global-admin": "192.0.2.1", "local-admin": 7}
    }
    assert refusals(
        "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n"
        " address-family ipv4 flowspec\n  neighbor 10.0.0.2 soo 65000:1\n"
    ) == [
        (4, "neighbor 10.0.0.2 soo 65000:1", "site-of-origin in family ipv4-flowspec")
    ]


def test_families_without_neighbor_defaults_are_written():
    b = bgp(
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 1\n"
        " address-family link-state\n"
        "  neighbor 10.0.0.2 activate\n"
        " exit-address-family\n"
        " address-family ipv4 unreachability\n"
        "  neighbor 10.0.0.2 activate\n"
        " exit-address-family\n"
    )
    assert b["neighbor"][0]["address-family"] == {
        "ipv4-unreachability": {"admin-state": "enable"},
        "link-state": {"admin-state": "enable"},
    }


def test_no_form_of_a_flag_on_a_member_inherits_the_group():
    # classic peer_flag_modify(): unsetting a flag that is off by default
    # takes the member's override away, the member follows its group
    b = bgp(
        "router bgp 1\n"
        " neighbor PG peer-group\n"
        " neighbor PG remote-as 2\n"
        " neighbor PG graceful-shutdown\n"
        " neighbor 10.0.0.2 peer-group PG\n"
        " neighbor 10.0.0.2 passive\n"
        " no neighbor 10.0.0.2 graceful-shutdown\n"
        " no neighbor 10.0.0.2 passive\n"
    )
    assert b["neighbor"] == [{"address": "10.0.0.2", "group": "PG"}]


def test_no_form_of_a_flag_on_by_default_is_an_explicit_false():
    # flags classic inverts (on by default): unsetting one is an override
    b = bgp(
        "router bgp 1\n"
        " neighbor PG peer-group\n"
        " neighbor PG remote-as 2\n"
        " neighbor 10.0.0.2 peer-group PG\n"
        " no neighbor 10.0.0.2 enforce-first-as\n"
        " neighbor eth0 interface peer-group PG\n"
        " no neighbor eth0 capability extended-nexthop\n"
        " neighbor 10.0.0.3 remote-as 2\n"
        " neighbor 10.0.0.3 capability extended-nexthop\n"
        " no neighbor 10.0.0.3 capability extended-nexthop\n"
    )
    assert b["neighbor"][0]["enforce-first-as"] is False
    assert b["neighbor"][1] == {"address": "10.0.0.3", "remote-as": 2}
    assert b["interface-neighbor"][0]["capability"] == {"extended-next-hop": False}


def test_family_settings_default_to_ipv4_unicast_outside_a_family():
    b = bgp(
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 1\n"
        " neighbor 10.0.0.2 route-reflector-client\n"
        " address-family ipv6 unicast\n"
        "  neighbor 10.0.0.2 activate\n"
        "  neighbor 10.0.0.2 next-hop-self force\n"
        "  neighbor 10.0.0.2 remove-private-AS all replace-AS\n"
        "  neighbor 10.0.0.2 allowas-in\n"
    )
    assert b["neighbor"][0]["address-family"] == {
        "ipv4-unicast": {"route-reflector-client": True},
        "ipv6-unicast": {
            "admin-state": "enable",
            "next-hop-self": {"enabled": True, "force": True},
            "remove-private-as": "replace-all",
            "allow-own-as": 3,
        },
    }


def test_allowas_in_with_a_route_map():
    b = bgp(
        "route-map M permit 10\n"
        "!\n"
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.3 remote-as 2\n"
        " neighbor 10.0.0.4 remote-as 2\n"
        " address-family ipv4 unicast\n"
        "  neighbor 10.0.0.2 allowas-in route-map M\n"
        "  neighbor 10.0.0.3 allowas-in route-map M origin\n"
        "  neighbor 10.0.0.4 allowas-in route-map M 2\n"
        "  neighbor 10.0.0.4 allowas-in 5\n"
        " address-family ipv6 unicast\n"
        "  neighbor 10.0.0.2 allowas-in route-map M 7\n"
    )
    own = [
        {
            f: {k: v for k, v in af.items() if k.startswith("allow-own-as")}
            for f, af in n["address-family"].items()
        }
        for n in b["neighbor"]
    ]
    assert own == [
        {
            "ipv4-unicast": {"allow-own-as": 3, "allow-own-as-route-map": "M"},
            "ipv6-unicast": {"allow-own-as": 7, "allow-own-as-route-map": "M"},
        },
        {"ipv4-unicast": {"allow-own-as": "origin", "allow-own-as-route-map": "M"}},
        # a line without the route-map takes it away
        {"ipv4-unicast": {"allow-own-as": 5}},
    ]
    assert [
        r[2]
        for r in refusals(
            "router bgp 1\n"
            " neighbor 10.0.0.2 remote-as 2\n"
            " address-family ipv4 unicast\n"
            "  neighbor 10.0.0.2 allowas-in route-map NONE\n"
        )
    ] == [
        "names route-map NONE that the router does not define "
        "(classic denies the routes, the model refuses the reference)"
    ]


def test_the_prefix_orf_of_a_family_adds_up_and_stays_out_of_vpn():
    b = bgp(
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.3 remote-as 2\n"
        " neighbor 10.0.0.4 remote-as 2\n"
        " address-family ipv4 unicast\n"
        "  neighbor 10.0.0.2 capability orf prefix-list both\n"
        "  neighbor 10.0.0.3 capability orf prefix-list send\n"
        "  neighbor 10.0.0.4 capability orf prefix-list receive\n"
        "  neighbor 10.0.0.4 capability orf prefix-list send\n"
        " address-family ipv6 multicast\n"
        "  neighbor 10.0.0.3 capability orf prefix-list receive\n"
    )
    orf = [
        {f: af.get("orf-prefix-list") for f, af in n["address-family"].items()}
        for n in b["neighbor"]
    ]
    assert orf == [
        {"ipv4-unicast": {"send": True, "receive": True}},
        {"ipv4-unicast": {"send": True}, "ipv6-multicast": {"receive": True}},
        {"ipv4-unicast": {"send": True, "receive": True}},
    ]
    assert [
        r[2]
        for r in refusals(
            "router bgp 1\n"
            " neighbor 10.0.0.2 remote-as 2\n"
            " address-family ipv4 vpn\n"
            "  neighbor 10.0.0.2 capability orf prefix-list both\n"
        )
    ] == ["orf-prefix-list/send in family ipv4-vpn"]


# ---------------------------------------------------------- instance families


def test_networks_redistribution_and_aggregates():
    b = bgp(
        "router bgp 1\n"
        " network 10.1.0.0/16\n"
        " address-family ipv6 uni\n"
        "  network 2001:db8::/32\n"
        "  redistribute ospf6 metric 5\n"
        "  aggregate-address 2001:db8::/31 summary-only\n"
    )
    assert b["address-family"] == {
        "ipv4-unicast": {"network": [{"prefix": "10.1.0.0/16"}]},
        "ipv6-unicast": {
            "network": [{"prefix": "2001:db8::/32"}],
            "redistribute": [{"protocol": "ospf", "metric": 5}],
            "aggregate": [{"prefix": "2001:db8::/31", "summary-only": True}],
        },
    }


def test_vpn_leaking_typed_rd_and_rt():
    doc = doc_of(
        "router bgp 1\n"
        "!\n"
        "router bgp 1 vrf blue\n"
        " address-family ipv4 unicast\n"
        "  rd vpn export 192.0.2.1:7\n"
        "  rt vpn import 65001:1 4200000000:2\n"
        "  label vpn export auto\n"
        "  import vpn\n"
    )
    leak = vrf_entry(doc, "blue")["address-family"]["ipv4-unicast"]["vpn-leaking"]
    assert leak == {
        "export-route-distinguisher": {
            "ipv4": {"administrator": "192.0.2.1", "assigned-number": 7}
        },
        "import-route-target": {
            "as2": [{"global-admin": 65001, "local-admin": 1}],
            "as4": [{"global-admin": 4200000000, "local-admin": 2}],
        },
        "export-label": "auto",
        "import-from-vpn": True,
    }


# ------------------------------------------------------------------ refusals


def test_an_unknown_line_in_an_instance_is_refused():
    assert refusals("router bgp 1\n frobnicate 3\n") == [
        (2, "frobnicate 3", "a line in router bgp the converter does not know")
    ]


def test_a_setting_before_the_neighbor_exists_is_refused():
    reason = refusals(
        "router bgp 1\n neighbor 10.0.0.2 timers 1 3\n neighbor 10.0.0.2 remote-as 2\n"
    )
    assert reason[0][0] == 2 and "classic refuses the line" in reason[0][2]


def test_every_refused_line_is_reported():
    lines = refusals(
        "router bgp 1\n address-family l2vpn evpn\n  advertise-all-vni\n exit-address-family\n"
        " bgp bestpath prefer-mpls-over-srv6\n"
        "dump bgp all /tmp/x\n"
    )
    assert [n for n, _, _ in lines] == [2, 5, 6]


def test_the_snmp_traps():
    t = top(
        "bgp snmp traps bgp4-mibv2\n"
        "no bgp snmp traps rfc4273\n"
        "no bgp snmp traps rfc4382\n"
        "bgp snmp traps rfc4382\n"
    )
    assert t["all-instances"]["snmp"] == {
        "traps": {"bgp4-mibv2": True, "rfc4273": False, "rfc4382": True}
    }
    assert top("no bgp snmp traps bgp4-mibv2\n")["all-instances"]["snmp"] == {
        "traps": {"bgp4-mibv2": False}
    }


# ---------------------------------------------------------- dynamic neighbors

DYN = "router bgp 1\n" " neighbor DYN peer-group\n" " neighbor DYN remote-as external\n"


def test_listen_ranges_and_limit_are_dynamic_neighbors():
    b = bgp(
        DYN + " bgp listen limit 20\n"
        " bgp listen range 10.0.0.1/24 peer-group DYN\n"
        " bgp listen range 2001:db8::/64 peer-group DYN\n"
    )
    assert b["dynamic-neighbors"] == {
        "maximum": 20,
        "range": [
            {"prefix": "10.0.0.0/24", "group": "DYN"},
            {"prefix": "2001:db8::/64", "group": "DYN"},
        ],
    }


def test_a_range_given_twice_is_one_entry():
    b = bgp(
        DYN + " bgp listen range 10.0.0.0/24 peer-group DYN\n"
        " bgp listen range 10.0.0.0/24 peer-group DYN\n"
    )
    assert b["dynamic-neighbors"] == {
        "range": [{"prefix": "10.0.0.0/24", "group": "DYN"}]
    }


def test_ranges_of_a_vrf_may_overlap_those_of_the_base_instance():
    doc = doc_of(
        DYN + " bgp listen range 10.0.0.0/8 peer-group DYN\n"
        "exit\n"
        + DYN.replace("router bgp 1", "router bgp 1 vrf red")
        + " bgp listen range 10.0.0.0/24 peer-group DYN\n"
    )
    assert vrf_entry(doc, "red")["dynamic-neighbors"]["range"] == [
        {"prefix": "10.0.0.0/24", "group": "DYN"}
    ]


def test_ranges_the_model_refuses_are_refused_with_the_reason():
    cases = [
        (
            "router bgp 1\n bgp listen range 10.0.0.0/8 peer-group X\n",
            "peer-group X is not defined before",
        ),
        (
            "router bgp 1\n neighbor DYN peer-group\n"
            " bgp listen range 10.0.0.0/8 peer-group DYN\n",
            classic.RANGE_NO_REMOTE_AS,
        ),
        (
            DYN.replace(
                "router bgp 1\n", "router bgp 1\n no bgp default ipv4-unicast\n"
            )
            + " bgp listen range 10.0.0.0/8 peer-group DYN\n",
            classic.RANGE_NO_FAMILY,
        ),
        (
            DYN + " bgp listen range fe80::/64 peer-group DYN\n",
            classic.RANGE_LINK_LOCAL,
        ),
        (
            DYN + " bgp listen range ::ffff:10.0.0.0/104 peer-group DYN\n",
            classic.RANGE_MAPPED,
        ),
        (
            DYN + " bgp listen range 10.0.0.0/8 peer-group DYN\n"
            " bgp listen range 10.1.0.0/16 peer-group DYN\n",
            classic.RANGE_OVERLAP,
        ),
        (
            DYN + " neighbor DYN2 peer-group\n neighbor DYN2 remote-as internal\n"
            " bgp listen range 10.0.0.0/8 peer-group DYN\n"
            " bgp listen range 10.0.0.0/8 peer-group DYN2\n",
            classic.RANGE_OVERLAP,
        ),
        (
            DYN
            + " bgp listen range 10.0.0.0/8 peer-group DYN\nexit\n"
            + DYN.replace("router bgp 1", "router bgp 2 view v")
            + " bgp listen range 10.2.0.0/16 peer-group DYN\n",
            classic.RANGE_SHARED,
        ),
    ]
    for text, reason in cases:
        assert reason in [r[2] for r in refusals(text)], text


def test_a_range_of_a_group_with_a_bind_interface_is_refused():
    assert refusals(
        DYN + " neighbor DYN interface eth0\n"
        " bgp listen range 10.0.0.0/8 peer-group DYN\n"
    )


def test_a_listen_limit_out_of_range_is_refused():
    assert refusals("router bgp 1\n bgp listen limit 0\n")
    assert refusals("router bgp 1\n bgp listen limit 65536\n")


def test_what_a_model_bgpd_refuses_is_refused_with_the_reason():
    peer = "router bgp 1 vrf red\n neighbor 2001:db8::2 remote-as 2\n"
    leak = "router bgp 1 vrf red\n address-family ipv4 unicast\n"
    cases = [
        ("router bgp 1\n bgp bestpath prefer-mpls-over-srv6\n", classic.SRV6_REASON),
        (peer + " neighbor 2001:db8::2 encapsulation-srv6\n", classic.SRV6_REASON),
        (
            peer + " neighbor 2001:db8::2 encapsulation-srv6-relax\n",
            classic.SRV6_REASON,
        ),
        (peer + " neighbor 2001:db8::2 encapsulation-mpls\n", classic.SRV6_REASON),
        ("router bgp 1\n segment-routing srv6\n  locator a\n", classic.SRV6_REASON),
        ("router bgp 1 vrf red\n sid vpn per-vrf export auto\n", classic.SRV6_REASON),
        (leak + "  sid vpn export auto\n", classic.SRV6_REASON),
        (
            leak + "  label vpn export allocation-mode per-nexthop\n",
            classic.PER_NEXT_HOP_REASON,
        ),
        (
            "router bgp 1\n!\ninterface eth0\n mpls bgp l3vpn-multi-domain-switching\n",
            classic.MULTI_DOMAIN_REASON,
        ),
    ]
    for text, reason in cases:
        assert [r[2] for r in refusals(text)] == [reason], text


def test_a_family_setting_bgpd_has_not_in_this_family():
    assert (
        refusals(
            "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n address-family ipv4 vpn\n"
            "  neighbor 10.0.0.2 default-originate\n"
        )[0][0]
        == 4
    )


def test_one_neighbor_however_its_address_is_spelled():
    b = bgp(
        "router bgp 1\n neighbor 2001:DB8::2 remote-as 2\n"
        " address-family ipv6 unicast\n  neighbor 2001:db8:0::2 activate\n"
    )
    assert b["neighbor"] == [
        {
            "address": "2001:db8::2",
            "remote-as": 2,
            "address-family": {"ipv6-unicast": {"admin-state": "enable"}},
        }
    ]


def test_the_lines_of_a_refused_block_follow_its_refusal():
    new, fres = conffile.convert_text(
        "router bgp 1\n"
        " address-family l2vpn evpn\n"
        "  advertise-all-vni\n"
        "  vni 10\n"
        "   rd 1:1\n"
        "  exit-vni\n"
        " exit-address-family\n"
        " neighbor 10.0.0.2 remote-as 2\n"
    )
    assert new is None
    assert [(n, f) for n, _, _, f in fres.refusals] == [
        (2, False),
        (3, True),
        (4, True),
        (5, True),
        (6, True),
    ]
    assert fres.result.instances[("base", None)].peers


def test_import_of_a_vrf_without_an_instance_is_refused():
    lines = refusals(
        "router bgp 1 vrf a\n address-family ipv4 unicast\n  import vrf b\n"
    )
    assert lines[0][0] == 3 and "without a BGP instance" in lines[0][2]


def test_an_import_of_the_default_vrf_names_the_vrf_default():
    doc = doc_of(
        "router bgp 1\n"
        "router bgp 1 vrf a\n address-family ipv4 unicast\n  import vrf default\n"
    )
    leaking = vrf_entry(doc, "a")["address-family"]["ipv4-unicast"]["vpn-leaking"]
    assert leaking["import-from-instance"] == [{"instance": "default"}]


def _rd(case, admin, num):
    return {case: {"administrator": admin, "assigned-number": num}}


def _source_rd(doc, name, family="ipv4-unicast"):
    leaking = vrf_entry(doc, name).get("address-family", {}).get(family, {})
    return leaking.get("vpn-leaking", {}).get("export-route-distinguisher")


ROUTER_IDS = (
    "router bgp 1\n bgp router-id 10.0.0.1\n"
    "router bgp 1 vrf a\n bgp router-id 10.0.0.9\n"
    " address-family ipv4 unicast\n  import vrf b\n exit-address-family\n"
    "router bgp 1 vrf b\n"
)


def test_a_vrf_imported_gets_an_rd_of_the_router_id():
    # b has no router ID of its own: the one of the default instance
    doc = doc_of(ROUTER_IDS)
    assert _source_rd(doc, "b") == _rd("ipv4", "10.0.0.1", 1)
    assert _source_rd(doc, "a") is None


def test_a_vrf_imported_gets_an_rd_of_its_own_router_id():
    doc = doc_of(ROUTER_IDS + " bgp router-id 10.0.0.2\n")
    assert _source_rd(doc, "b") == _rd("ipv4", "10.0.0.2", 1)


def test_the_default_instance_imported_gets_an_rd_of_the_as():
    doc = doc_of(
        "router bgp 65000\n"
        "router bgp 65000 vrf a\n address-family ipv4 unicast\n  import vrf default\n"
    )
    assert _source_rd(doc, "default") == _rd("as2", 65000, 1)
    doc = doc_of(
        "router bgp 4200000000\n"
        "router bgp 4200000000 vrf a\n address-family ipv6 unicast\n"
        "  import vrf default\n"
    )
    assert _source_rd(doc, "default", "ipv6-unicast") == _rd("as4", 4200000000, 1)
    assert _source_rd(doc, "default") is None


def test_a_vpn_network_takes_its_route_map():
    doc = doc_of(
        "route-map M permit 10\n!\n"
        "router bgp 1\n"
        " address-family ipv4 vpn\n"
        "  network 10.1.0.0/24 rd 1:1 label 100 route-map M\n"
        "  network 10.2.0.0/24 rd 1:2 label 200\n"
        " exit-address-family\n"
    )
    bgp = doc["frr-vrf:vrf"][0]["frr-bgp:bgp"]
    assert bgp["address-family"]["ipv4-vpn"]["network"]["rd-as2"] == [
        {
            "administrator": 1,
            "assigned-number": 1,
            "prefix": "10.1.0.0/24",
            "label": 100,
            "route-map": "M",
        },
        {
            "administrator": 1,
            "assigned-number": 2,
            "prefix": "10.2.0.0/24",
            "label": 200,
        },
    ]


def test_the_rd_of_a_source_avoids_every_rd_and_route_target_of_the_text():
    doc = doc_of(
        "router bgp 1\n bgp router-id 10.0.0.1\n"
        " address-family ipv4 vpn\n  network 10.1.0.0/24 rd 10.0.0.1:1 label 100\n"
        " exit-address-family\n"
        "router bgp 1 vrf a\n address-family ipv4 unicast\n"
        "  import vrf b\n  import vrf c\n"
        " exit-address-family\n"
        "router bgp 1 vrf d\n address-family ipv4 unicast\n"
        "  rt vpn import 10.0.0.1:2\n exit-address-family\n"
        "router bgp 1 vrf c\n"
        "router bgp 1 vrf b\n"
    )
    assert _source_rd(doc, "b") == _rd("ipv4", "10.0.0.1", 3)
    assert _source_rd(doc, "c") == _rd("ipv4", "10.0.0.1", 4)


def test_the_rd_of_a_source_does_not_follow_the_order_of_the_blocks():
    head = (
        "router bgp 1\n"
        "router bgp 1 vrf a\n address-family ipv4 unicast\n"
        "  import vrf b\n  import vrf c\n"
    )
    one = doc_of(head + "router bgp 1 vrf b\nrouter bgp 1 vrf c\n")
    two = doc_of(
        head.replace("vrf b\n  import vrf c", "vrf c\n  import vrf b")
        + "router bgp 1 vrf c\nrouter bgp 1 vrf b\n"
    )
    for doc in (one, two):
        assert _source_rd(doc, "b") == _rd("as2", 1, 1)
        assert _source_rd(doc, "c") == _rd("as2", 1, 2)


def test_both_families_of_a_source_share_its_rd():
    doc = doc_of(
        "router bgp 1\n"
        "router bgp 1 vrf a\n"
        " address-family ipv4 unicast\n  import vrf b\n exit-address-family\n"
        " address-family ipv6 unicast\n  import vrf b\n exit-address-family\n"
        "router bgp 1 vrf b\n"
    )
    assert _source_rd(doc, "b") == _rd("as2", 1, 1)
    assert _source_rd(doc, "b", "ipv6-unicast") == _rd("as2", 1, 1)


def test_a_source_with_an_rd_in_the_text_keeps_it():
    doc = doc_of(
        "router bgp 1\n"
        "router bgp 1 vrf a\n address-family ipv4 unicast\n  import vrf b\n"
        " exit-address-family\n"
        "router bgp 1 vrf b\n address-family ipv4 unicast\n  rd vpn export 1:1\n"
    )
    assert _source_rd(doc, "b") == _rd("as2", 1, 1)


def test_the_rd_written_for_a_source_is_a_note():
    _, fres = conffile.convert_text(ROUTER_IDS)
    assert fres.notes == [
        "RD 10.0.0.1:1 written on vrf b (ipv4-unicast), which another"
        " instance imports"
    ]


def test_a_capability_default_after_a_peer_is_refused():
    assert bgp(
        "router bgp 1\n bgp default link-local-capability\n neighbor 10.0.0.2 remote-as 2\n"
    )["neighbor-defaults"] == {"capability": {"link-local-next-hop": True}}
    assert (
        "only to later peers"
        in refusals(
            "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n bgp default link-local-capability\n"
        )[0][2]
    )


VIEW_LINES = [
    "redistribute connected",
    "redistribute table-direct 2200",
    "redistribute ospf 2",
    "import vpn",
    "rt vpn both 65000:1",
    "import vrf red",
]


def test_what_a_view_does_not_take_is_refused():
    for line in VIEW_LINES:
        text = "router bgp 65000 view RS\n address-family ipv4 unicast\n  %s\n" % line
        assert refusals(text) == [(3, line, classic.VIEW_REASON)], line
    text = (
        "router bgp 65000 view RS\n address-family ipv4 vpn\n"
        "  network 10.0.0.0/24 rd 1:1 label 10\n"
    )
    assert [r[2] for r in refusals(text)] == [classic.VIEW_REASON]


def test_the_base_instance_takes_redistribute_and_networks():
    b = bgp(
        "router bgp 65000\n address-family ipv4 unicast\n  redistribute connected\n"
        "  network 10.0.0.0/24\n"
    )
    af = b["address-family"]["ipv4-unicast"]
    assert af["redistribute"] == [{"protocol": "connected"}]
    v = top(
        "router bgp 65000 view RS\n address-family ipv4 unicast\n"
        "  network 10.0.0.0/24\n"
    )["view"][0]
    assert v["address-family"]["ipv4-unicast"]["network"] == [{"prefix": "10.0.0.0/24"}]


LEAK_BASE = "router bgp 65000\nexit\n"
LEAK_FULL = [
    "rd vpn export 65000:1",
    "rt vpn both 65000:1",
    "label vpn export 100",
    "export vpn",
    "import vpn",
]


def _leak(lines, base=LEAK_BASE, name="red"):
    return (
        base
        + "router bgp 65000 vrf %s\n address-family ipv4 unicast\n" % name
        + "".join("  %s\n" % line for line in lines)
        + " exit-address-family\nexit\n"
    )


def test_vpn_leaking_with_everything_it_needs_converts():
    doc = doc_of(_leak(LEAK_FULL))
    leak = vrf_entry(doc, "red")["address-family"]["ipv4-unicast"]["vpn-leaking"]
    assert leak["export-to-vpn"] and leak["import-from-vpn"]


def test_vpn_leaking_states_the_model_refuses_are_refused():
    cases = [
        ("rd vpn export 65000:1", "export vpn", classic.LEAK_NO_RD),
        ("rt vpn both 65000:1", "export vpn", classic.LEAK_NO_RT),
        ("label vpn export 100", "export vpn", classic.LEAK_NO_LABEL),
    ]
    for missing, at, reason in cases:
        lines = [line for line in LEAK_FULL if line != missing]
        lineno = 5 + lines.index(at)
        assert (lineno, at, reason) in refusals(_leak(lines)), missing
    lines = ["rt vpn export 65000:1"] + [
        line for line in LEAK_FULL if not line.startswith("rt ")
    ]
    lineno = 5 + lines.index("import vpn")
    assert (lineno, "import vpn", classic.LEAK_IMPORT_NO_RT) in refusals(_leak(lines))


def test_vpn_leaking_of_a_tenant_needs_the_base_instance():
    assert [r[2] for r in refusals(_leak(LEAK_FULL, base=""))] == [
        classic.LEAK_NO_BASE,
        classic.LEAK_NO_BASE,
    ]


def test_two_instances_cannot_export_with_one_rd_or_one_label():
    text = _leak(LEAK_FULL) + _leak(LEAK_FULL, base="", name="blue")
    reasons = [r[2] for r in refusals(text)]
    assert classic.LEAK_SHARED_RD in reasons and classic.LEAK_SHARED_LABEL in reasons
    both = (
        LEAK_BASE
        + "router bgp 65000 vrf red\n"
        + " address-family ipv4 unicast\n"
        + "".join("  %s\n" % line for line in LEAK_FULL)
        + " exit-address-family\n"
        + " address-family ipv6 unicast\n"
        + "".join("  %s\n" % line for line in LEAK_FULL)
        + " exit-address-family\nexit\n"
    )
    doc_of(both)


# ------------------------------------------------------------ --validate

YANG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "yang")


def _yang_dirs():
    """yang/, its ietf/ and YANG_EXTRA_DIRS (an ietf-inet-types of 2021 or
    later), or a skip."""
    extra = [d for d in os.environ.get("YANG_EXTRA_DIRS", "").split(":") if d]
    if subprocess.run(["which", "yanglint"], stdout=subprocess.DEVNULL).returncode:
        pytest.skip("yanglint missing")
    if not any(glob.glob(os.path.join(d, "ietf-inet-types@202*.yang")) for d in extra):
        pytest.skip("a newer ietf-inet-types (YANG_EXTRA_DIRS) missing")
    return [YANG, os.path.join(YANG, "ietf")] + extra


def test_every_converted_section_validates():
    "--validate loads every module a section holds, the profile's too."
    dirs = _yang_dirs()
    rmap = {"frr-route-map:lib": {"route-map": [{"name": "M"}]}}
    texts = [
        "frr defaults datacenter\nrouter bgp 65001\n"
        " neighbor 10.0.0.2 remote-as external\n",
        "frr defaults datacenter\nhostname r1\n",
        conffile.with_section(
            "frr defaults datacenter\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n"
            " neighbor 10.0.0.2 route-map M in\n",
            rmap,
        ),
    ]
    for text in texts:
        new, fres = conffile.convert_text(text)
        assert fres.refusals == [] and new is not None
        assert convert.validate(new, dirs) is None, new


def test_validate_refuses_a_module_that_is_not_model_driven():
    """mgmtd takes only model-driven modules in a section: --validate
    refuses a section with another module's configuration, whatever its
    schema says."""
    dirs = [YANG, os.path.join(YANG, "ietf")]
    text = conffile.with_section(
        "hostname r1\n", {"frr-vrf:lib": {"vrf": [{"name": "blue"}]}}
    )
    err = convert.validate(text, dirs)
    assert err is not None and "frr-vrf:lib" in err, err
    assert "not model-driven" in err, err


def test_validate_decides_by_the_top_level_node():
    """frr-vrf marks its list vrf model-driven and leaves its lib to the
    legacy CLI: a section with the list is taken."""
    dirs = [YANG, os.path.join(YANG, "ietf")]
    assert model.model_driven("frr-vrf:vrf", dirs)
    assert not model.model_driven("frr-vrf:lib", dirs)
    assert model.model_driven("frr-bgp:bgp", dirs)
    text = conffile.with_section("hostname r1\n", {"frr-vrf:vrf": [{"name": "blue"}]})
    assert convert.validate(text, _yang_dirs()) is None


# ------------------------------------------------------------ type

VPN = (
    "router bgp 1\n"
    " neighbor 10.0.0.2 remote-as 1\n"
    " address-family ipv4 vpn\n"
    "  neighbor 10.0.0.2 activate\n"
    " exit-address-family\n"
    "exit\n"
)
LEAK = (
    "router bgp 1 vrf blue\n"
    " address-family ipv4 unicast\n"
    "  rd vpn export 1:1\n"
    "  rt vpn both 1:1\n"
    "  label vpn export auto\n"
    "  export vpn\n"
    "  import vpn\n"
    " exit-address-family\n"
    "exit\n"
)


def types(doc):
    "The type of every vrf entry, None where none is written."
    return {e["name"]: e.get("type") for e in doc["frr-vrf:vrf"]}


@pytest.mark.parametrize(
    "text,want",
    [
        ("router bgp 1\n neighbor 10.0.0.2 remote-as 1\n", {"default": None}),
        (VPN, {"default": "underlay"}),
        ("router bgp 1\nexit\n" + LEAK, {"default": None, "blue": "tenant"}),
        (VPN + LEAK, {"default": "underlay", "blue": "tenant"}),
        (
            "router bgp 1\n"
            " address-family ipv4 vpn\n"
            "  network 10.9.0.0/24 rd 1:9 label 9\n"
            " exit-address-family\n"
            " address-family ipv4 unicast\n"
            "  rd vpn export 1:2\n"
            "  rt vpn both 1:2\n"
            "  label vpn export auto\n"
            "  export vpn\n"
            " exit-address-family\n"
            "exit\n",
            {"default": "shared"},
        ),
        (
            "router bgp 1\n!\nrouter bgp 1 vrf red\n"
            " address-family ipv4 unicast\n  import vrf blue\n"
            " exit-address-family\nexit\n!\nrouter bgp 1 vrf blue\nexit\n",
            {"default": None, "red": None, "blue": "tenant"},
        ),
    ],
)
def test_the_type_follows_the_bgp_of_the_entry(text, want):
    """A VPN family makes the entry an underlay, a leak with the VPN table a
    tenant, both shared. An import from an instance needs no type at the
    importer. Its source gets an RD, which only a tenant has."""
    doc = doc_of(text)
    assert types(doc) == want
    for entry in doc["frr-vrf:vrf"]:
        assert list(entry)[:2] == ["name", "type"] or "type" not in entry


@pytest.mark.parametrize("text", [VPN, "router bgp 1\nexit\n" + LEAK, VPN + LEAK])
def test_a_typed_section_validates(text):
    new, fres = conffile.convert_text(text)
    assert fres.refusals == [] and new is not None
    assert convert.validate(new, _yang_dirs()) is None, new


@pytest.mark.parametrize(
    "tool,text",
    [
        (
            "static",
            "ip route 10.0.0.0/24 192.0.2.1 vrf blue nexthop-vrf default\n"
            "ip route 10.1.0.0/24 192.0.2.1 nexthop-vrf red\n",
        ),
        (
            "bfd",
            "interface eth0\n ip address 10.0.1.1/24\nexit\n"
            "bfd\n peer 10.0.1.2 interface eth0\n exit\n"
            " peer 10.0.9.2 multihop local-address 10.0.9.1 vrf red\n exit\nexit\n",
        ),
        (
            "zebra",
            "ip router-id 10.0.0.1\nvrf red\n ip router-id 10.0.0.2\nexit-vrf\n",
        ),
    ],
)
def test_the_sections_of_the_other_daemons_validate(tool, text):
    "The vrf entries static routes, BFD and zebra's router make validate."
    import bfd
    import static
    import zebra

    new = {"static": static, "bfd": bfd, "zebra": zebra}[tool].convert_text(text)[0]
    assert new is not None
    assert convert.validate(new, _yang_dirs()) is None, new
