# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The policy part's tests: the route-maps and lists of a router's daemon
files as the modules mgmtd holds them in, and the bindings of a model
bgpd. No FRR, no daemon.

    python3 -m pytest -q tools/bgp-convert/test_policy.py
"""

import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import classic  # noqa: E402
import conffile  # noqa: E402
import policy  # noqa: E402
import suite  # noqa: E402

TOPOTESTS = os.path.join(os.path.dirname(__file__), "..", "..", "tests", "topotests")
ALL_PROTOCOL = os.path.join(TOPOTESTS, "all_protocol_startup")

LIES = "route-map LIES deny 10\n  match interface notpresent\n!\n"
PROGRAM = (
    "def setup_module(mod):\n"
    '    net["r1"].loadConf("zebra", "r1/zebra.conf")\n'
    '    net["r1"].loadConf("bgpd", "r1/bgpd.conf")\n'
)
BGPD = (
    "router bgp 100\n"
    " neighbor 192.168.7.10 remote-as 100\n"
    " address-family ipv4 unicast\n"
    "  neighbor 192.168.7.10 route-map bgp-map in\n"
    " exit-address-family\n"
    "!\n"
    "ip prefix-list P seq 5 permit 192.168.0.0/24\n"
    "!\n"
    "route-map bgp-map permit 10\n"
    " match ip address prefix-list P\n"
    " set local-preference 100\n"
    "!\n"
) + LIES


def section(text):
    return json.loads(text.split("\nyang-config json\n")[1])


def router(tmp_path, files, program=PROGRAM):
    root = tmp_path / "s"
    (root / "r1").mkdir(parents=True)
    for name, text in files.items():
        (root / "r1" / name).write_text(text)
    (root / "test_s.py").write_text(program)
    return suite.convert_suite(str(root))


def all_protocol_copy(tmp_path):
    """r1 of all_protocol_startup without its filter-lists, which a model
    bgpd has not built."""
    root = tmp_path / "aps"
    shutil.copytree(ALL_PROTOCOL, root)
    bgpd = root / "r1" / "bgpd.conf"
    bgpd.write_text(
        "".join(
            line
            for line in bgpd.read_text().splitlines(True)
            if "filter-list" not in line
        )
    )
    return root


# ------------------------------------------------------------- one router


def test_all_protocol_startup_is_refused_by_its_filter_lists_only():
    sres = suite.convert_suite(ALL_PROTOCOL)
    assert sres.refusals, "the suite was converted"
    assert {(r[0], r[3]) for r in sres.refusals} == {
        ("r1/bgpd.conf", classic.POLICY_REASON)
    }
    assert sorted(r[2].split()[2] for r in sres.refusals) == [
        "filter-list",
        "filter-list",
        "filter-list",
        "filter-list",
    ]


def test_the_policy_of_all_daemon_files_is_one_set_of_objects(tmp_path):
    root = all_protocol_copy(tmp_path)
    sres = suite.convert_suite(str(root))
    assert sres.ok, sres.refusals
    doc = section(sres.outputs["r1/zebra.conf"])
    maps = doc["frr-route-map:lib"]["route-map"]
    assert [m["name"] for m in maps] == ["LIES", "bgp-map"]
    assert maps[0]["entry"] == [
        {
            "sequence": 10,
            "action": "deny",
            "match-condition": [
                {
                    "condition": "frr-route-map:interface",
                    "rmap-match-condition": {"interface": "notpresent"},
                }
            ],
        }
    ]
    assert maps[1]["entry"][0]["set-action"] == [
        {
            "action": "frr-bgp-route-map:set-community",
            "rmap-set-action": {
                "frr-bgp-route-map:community-string": "100:100 additive"
            },
        },
        {
            "action": "frr-bgp-route-map:set-local-preference",
            "rmap-set-action": {"frr-bgp-route-map:local-pref": "100"},
        },
    ]
    assert maps[1]["entry"][1]["set-action"][0] == {
        "action": "frr-route-map:set-metric",
        "rmap-set-action": {"value": 10},
    }
    assert doc["frr-filter:lib"]["prefix-list"] == [
        {
            "type": "ipv4",
            "name": "bgp-filter-v4",
            "remark": "dummy-test-prefix-list",
            "entry": [
                {"sequence": 5, "action": "permit", "ipv4-prefix": "192.168.0.0/24"}
            ],
        },
        {
            "type": "ipv6",
            "name": "bgp-filter-v4",
            "entry": [{"sequence": 5, "action": "permit", "ipv6-prefix": "fc00::/64"}],
        },
        {
            "type": "ipv6",
            "name": "bgp-filter-v6",
            "remark": "dummy-test-prefix-list-v6",
        },
    ]
    bgp = doc["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]
    maps_in = {
        n["address"]: {
            f: v.get("import-route-map") for f, v in n["address-family"].items()
        }
        for n in bgp["neighbor"]
        if "address-family" in n
    }
    assert maps_in == {
        "192.168.7.10": {"ipv4-unicast": "bgp-map"},
        "192.168.7.20": {"ipv4-unicast": "bgp-map"},
        "fc00:0:0:8::1000": {"ipv6-unicast": "bgp-map"},
        "fc00:0:0:8::2000": {"ipv6-unicast": "bgp-map"},
    }


def test_policy_text_leaves_every_daemon_file(tmp_path):
    root = all_protocol_copy(tmp_path)
    sres = suite.convert_suite(str(root))
    assert sres.ok, sres.refusals
    for rel in ("r1/bgpd.conf", "r1/ripd.conf", "r1/ripngd.conf"):
        assert "route-map" not in sres.outputs[rel], rel
        assert "prefix-list" not in sres.outputs[rel], rel
    zebra = sres.outputs["r1/zebra.conf"].split("\nyang-config json\n")[0]
    assert "route-map" not in zebra
    assert "router rip" in sres.outputs["r1/ripd.conf"]


def test_the_same_name_defined_differently_stops_the_conversion(tmp_path):
    root = all_protocol_copy(tmp_path)
    ospfd = root / "r1" / "ospfd.conf"
    ospfd.write_text(ospfd.read_text() + "route-map LIES deny 10\n match interface x\n")
    sres = suite.convert_suite(str(root))
    reasons = [r[3] for r in sres.refusals]
    assert reasons == [
        policy.DIFFERS % ("route-map", "LIES", "r1/bgpd.conf", "r1/ospfd.conf")
    ]


def test_a_daemon_that_reads_its_own_text_is_compared_too(tmp_path):
    sres = router(
        tmp_path,
        {
            "zebra.conf": "!\n",
            "bgpd.conf": BGPD,
            "ospf6d.conf": "route-map LIES permit 10\n",
        },
    )
    assert [r[3] for r in sres.refusals] == [
        policy.DIFFERS % ("route-map", "LIES", "r1/bgpd.conf", "r1/ospf6d.conf")
    ]


def test_every_daemon_file_loses_its_policy_to_the_section(tmp_path):
    sres = router(
        tmp_path,
        {
            "zebra.conf": "!\n",
            "bgpd.conf": BGPD,
            "isisd.conf": "router isis 1\n!\nroute-map ISIS permit 10\n match tag 5\n",
            "pimd.conf": "ip prefix-list P seq 5 permit 192.168.0.0/24\n"
            "access-list A seq 5 permit 10.0.0.0/8\n"
            "mac access-list M seq 5 permit 00:00:5e:00:53:01\n"
            "mac access-list M seq 10 deny any\n"
            "ipv6 access-list A6 seq 5 deny any\n",
            "ospf6d.conf": LIES + "router ospf6\n",
        },
    )
    assert sres.ok, sres.refusals
    doc = section(sres.outputs["r1/zebra.conf"])
    maps = doc["frr-route-map:lib"]["route-map"]
    assert [m["name"] for m in maps] == ["ISIS", "LIES", "bgp-map"]
    assert [(a["type"], a["name"]) for a in doc["frr-filter:lib"]["access-list"]] == [
        ("ipv4", "A"),
        ("ipv6", "A6"),
        ("mac", "M"),
    ]
    assert doc["frr-filter:lib"]["access-list"][2]["entry"] == [
        {"sequence": 5, "action": "permit", "mac": "00:00:5e:00:53:01"},
        {"sequence": 10, "action": "deny", "any": [None]},
    ]
    # P of pimd.conf and of bgpd.conf is one object
    assert [p["name"] for p in doc["frr-filter:lib"]["prefix-list"]] == ["P"]
    assert sres.outputs["r1/isisd.conf"] == "router isis 1\n!\n"
    assert sres.outputs["r1/pimd.conf"] == ""
    assert sres.outputs["r1/ospf6d.conf"] == "!\nrouter ospf6\n"


def test_a_bound_map_the_router_does_not_define_is_refused(tmp_path):
    sres = router(
        tmp_path,
        {"zebra.conf": "!\n", "bgpd.conf": BGPD.replace("bgp-map in", "nomap in")},
    )
    assert sres.refusals == [
        (
            "r1/bgpd.conf",
            4,
            "neighbor 192.168.7.10 route-map nomap in",
            policy.UNDEFINED % ("route-map", "nomap"),
            False,
        )
    ]


def test_a_list_a_bound_map_names_must_be_defined(tmp_path):
    sres = router(
        tmp_path,
        {"zebra.conf": "!\n", "bgpd.conf": BGPD.replace("prefix-list P seq", "#")},
    )
    assert [r[3] for r in sres.refusals] == [
        policy.UNDEFINED % ("prefix-list", "ipv4 P")
    ]


def test_an_unbound_map_may_name_a_missing_list(tmp_path):
    text = BGPD + "route-map U permit 10\n match ip address prefix-list NONE\n"
    sres = router(tmp_path, {"zebra.conf": "!\n", "bgpd.conf": text})
    assert sres.ok, sres.refusals


# ------------------------------------------------------- the bindings


def per_daemon_refusals(text):
    return [r[2] for r in conffile.FileResult("bgpd.conf", text, True).refusals]


OBJECTS = (
    "route-map M permit 10\n set metric 5\n!\n"
    "ip prefix-list P seq 5 permit any\n"
    "ipv6 prefix-list P6 seq 5 permit any\n"
    "access-list A seq 5 permit any\n"
    "bgp as-path access-list F permit _1_\n"
)
HEAD = "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n"


def converted(text):
    new, fres = conffile.convert_text(OBJECTS + text)
    assert fres.refusals == [], fres.refusals
    return section(new)["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]


def test_every_neighbor_binding_the_model_builds_is_mapped():
    lines = (
        "  neighbor 10.0.0.2 route-map M in\n"
        "  neighbor 10.0.0.2 route-map M out\n"
        "  neighbor 10.0.0.2 prefix-list P in\n"
        "  neighbor 10.0.0.2 distribute-list A out\n"
        "  neighbor 10.0.0.2 filter-list F in\n"
        "  neighbor 10.0.0.2 filter-list F out\n"
        "  neighbor 10.0.0.2 unsuppress-map M\n"
        "  neighbor 10.0.0.2 default-originate route-map M\n"
    )
    bgp = converted(HEAD + " address-family ipv4 unicast\n" + lines)
    assert bgp["neighbor"][0]["address-family"]["ipv4-unicast"] == {
        "import-route-map": "M",
        "export-route-map": "M",
        "import-prefix-list": "P",
        "export-access-list": "A",
        "import-as-path-list": "F",
        "export-as-path-list": "F",
        "unsuppress-route-map": "M",
        "default-originate": {"enabled": True, "route-map": "M"},
    }
    bgp = converted(
        HEAD
        + " address-family ipv6 multicast\n"
        + "  neighbor 10.0.0.2 activate\n"
        + "  neighbor 10.0.0.2 prefix-list P6 out\n"
    )
    assert (
        bgp["neighbor"][0]["address-family"]["ipv6-multicast"]["export-prefix-list"]
        == "P6"
    )


def test_every_family_binding_the_model_builds_is_mapped():
    bgp = converted(
        HEAD + " address-family ipv4 unicast\n"
        "  network 10.1.0.0/16 route-map M\n"
        "  aggregate-address 10.2.0.0/16 route-map M suppress-map S\n"
        "  redistribute connected route-map M\n"
        "  redistribute static metric 7 route-map M\n"
        "  table-map M\n"
        "  route-map vpn import M\n"
        "  route-map vpn export M\n" + "route-map S permit 10\n"
    )
    af = bgp["address-family"]["ipv4-unicast"]
    assert af["network"] == [{"prefix": "10.1.0.0/16", "route-map": "M"}]
    assert af["aggregate"] == [
        {"prefix": "10.2.0.0/16", "route-map": "M", "suppress-route-map": "S"}
    ]
    assert af["redistribute"] == [
        {"protocol": "connected", "route-map": "M"},
        {"protocol": "static", "metric": 7, "route-map": "M"},
    ]
    assert af["rib-route-map"] == "M"
    assert af["vpn-leaking"] == {"import-route-map": "M", "export-route-map": "M"}


def per_daemon_refusals(text):
    return [r[2] for r in conffile.FileResult("bgpd.conf", text, True).refusals]


def test_the_bindings_the_model_does_not_build_stay_refused():
    for line in (
        " neighbor 10.0.0.2 advertise-map M exist-map M\n",
        " neighbor 10.0.0.2 capability orf prefix-list both\n",
        " distance 20 10.0.0.0/8 A\n",
        " address-family ipv4 vpn\n  neighbor 10.0.0.2 route-map M in\n",
        " address-family ipv6 multicast\n  table-map M\n",
    ):
        assert classic.POLICY_REASON in per_daemon_refusals(HEAD + line), line


def test_a_prefix_list_of_the_other_family_is_not_defined():
    new, fres = conffile.convert_text(
        OBJECTS
        + HEAD
        + " address-family ipv6 unicast\n  neighbor 10.0.0.2 activate\n"
        + "  neighbor 10.0.0.2 prefix-list P in\n"
    )
    assert [r[:3] for r in fres.refusals] == [
        (
            len(OBJECTS.splitlines()) + 5,
            "neighbor 10.0.0.2 prefix-list P in",
            policy.UNDEFINED % ("prefix-list", "ipv6 P"),
        )
    ]


def test_the_route_map_delay_timer_keeps_bgpd_classic():
    assert per_daemon_refusals(HEAD + " bgp route-map delay-timer 5\n") == [
        classic.DELAY_TIMER_REASON
    ]


def binding_refusals(maps, line):
    new, fres = conffile.convert_text(OBJECTS + maps + HEAD + line)
    return [r[2] for r in fres.refusals]


def test_a_bound_map_with_a_clause_its_binding_does_not_apply_is_refused():
    ospf = "route-map O permit 10\n set metric-type type-1\n!\n"
    assert binding_refusals(ospf, " neighbor 10.0.0.2 route-map O in\n") == [
        policy.NOT_APPLIED % ("O", 10, "set metric-type type-1", "bgp-import")
    ]
    lpref = "route-map L permit 10\n set local-preference 5\n!\n"
    assert binding_refusals(
        lpref, " aggregate-address 10.2.0.0/16 suppress-map L\n"
    ) == [policy.NOT_APPLIED % ("L", 10, "set local-preference 5", "bgp-suppress")]
    assert binding_refusals(lpref, " table-map L\n") == [
        policy.NOT_APPLIED % ("L", 10, "set local-preference 5", "bgp-rib")
    ]
    # a map it calls counts, the metric is kept by the RIB copy
    assert binding_refusals(
        "route-map C permit 10\n call O\n!\n" + ospf, " table-map C\n"
    ) == [policy.NOT_APPLIED % ("O", 10, "set metric-type type-1", "bgp-rib")]
    assert binding_refusals("", " table-map M\n") == []


def test_a_router_the_model_refuses_keeps_a_classic_bgpd(tmp_path):
    sres = router(
        tmp_path,
        {"zebra.conf": "!\n", "bgpd.conf": BGPD.replace("bgp-map in", "nomap in")},
    )
    assert sres.state == "policy only"
    assert "nomap in" in sres.written["r1/bgpd.conf"]
    assert "r1/test_s.py" not in sres.written and "test_s.py" not in sres.written


def test_an_integrated_file_puts_its_policy_into_its_section():
    text = "hostname r1\n" + BGPD + "bgp as-path access-list AP permit _1_\n"
    new, fres = conffile.convert_text(text, "frr.conf")
    assert fres.refusals == []
    head, doc = new.split("\nyang-config json\n")
    for word in ("route-map", "prefix-list", "as-path", "router bgp"):
        assert word not in head, word
    assert head.startswith("hostname r1\n")
    doc = json.loads(doc)
    assert [m["name"] for m in doc["frr-route-map:lib"]["route-map"]] == [
        "LIES",
        "bgp-map",
    ]
    assert [p["name"] for p in doc["frr-filter:lib"]["prefix-list"]] == ["P"]
    assert doc["frr-bgp-policy:bgp-policy"]["as-path-list"][0]["name"] == "AP"
    (neighbor,) = doc["frr-services:services"]["l3vpn"][0]["frr-bgp:bgp"]["neighbor"]
    assert neighbor["address-family"]["ipv4-unicast"]["import-route-map"] == "bgp-map"


def test_a_bound_map_an_integrated_file_does_not_define_is_refused():
    new, fres = conffile.convert_text(BGPD.replace("bgp-map in", "nomap in"))
    assert new is None
    assert [r[:3] for r in fres.refusals] == [
        (
            4,
            "neighbor 192.168.7.10 route-map nomap in",
            policy.UNDEFINED % ("route-map", "nomap"),
        )
    ]


def test_an_integrated_file_with_bgp_and_policy_converts_in_a_suite(tmp_path):
    root = tmp_path / "s"
    (root / "r1").mkdir(parents=True)
    (root / "r1" / "frr.conf").write_text(BGPD)
    (root / "test_s.py").write_text(
        "def setup_module(mod):\n"
        "    for rname, router in tgen.routers().items():\n"
        '        router.load_frr_config("frr.conf")\n'
    )
    sres = suite.convert_suite(str(root))
    assert sres.ok, sres.refusals
    doc = section(sres.outputs["r1/frr.conf"])
    assert "frr-route-map:lib" in doc and "frr-services:services" in doc


# ------------------------------------------------------- the objects


def objects(text):
    res = policy.read(text, "f")
    assert res.refusals == []
    return policy.modules(res.objects)


def test_list_entries_without_a_sequence_count_up_by_five():
    doc = objects(
        "ip prefix-list P permit 10.0.0.0/8 le 24\n"
        "ip prefix-list P deny any\n"
        "access-list A permit 10.0.0.0/8\n"
        "access-list A remark r\n"
        "access-list A seq 20 deny any\n"
    )
    assert doc["frr-filter:lib"] == {
        "access-list": [
            {
                "type": "ipv4",
                "name": "A",
                "remark": "r",
                "entry": [
                    {"sequence": 5, "action": "permit", "ipv4-prefix": "10.0.0.0/8"},
                    {"sequence": 20, "action": "deny", "any": [None]},
                ],
            }
        ],
        "prefix-list": [
            {
                "type": "ipv4",
                "name": "P",
                "entry": [
                    {
                        "sequence": 5,
                        "action": "permit",
                        "ipv4-prefix": "10.0.0.0/8",
                        "ipv4-prefix-length-lesser-or-equal": 24,
                    },
                    {"sequence": 10, "action": "deny", "any": [None]},
                ],
            }
        ],
    }


def test_the_lists_of_bgp_are_frr_bgp_policy():
    doc = objects(
        "bgp as-path access-list AP seq 10 permit _65001_\n"
        "bgp community-list standard C permit 65002:1 65002:2\n"
        "bgp large-community-list expanded L deny ^1:\n"
    )
    assert doc["frr-bgp-policy:bgp-policy"] == {
        "as-path-list": [
            {
                "name": "AP",
                "entry": [{"sequence": 10, "action": "permit", "regex": "_65001_"}],
            }
        ],
        "community-list": [
            {
                "name": "C",
                "type": "standard",
                "entry": [
                    {
                        "sequence": 5,
                        "action": "permit",
                        "community": [
                            {"global-admin": 65002, "local-admin": 1},
                            {"global-admin": 65002, "local-admin": 2},
                        ],
                    }
                ],
            }
        ],
        "large-community-list": [
            {
                "name": "L",
                "type": "expanded",
                "entry": [{"sequence": 5, "action": "deny", "regex": "^1:"}],
            }
        ],
    }


def test_a_clause_the_converter_does_not_map_is_refused():
    res = policy.read("route-map M permit 10\n set tag 5\n", "f")
    assert res.refusals == [(2, "set tag 5", policy.UNMAPPED)]


def entry_of(text):
    "The one entry of the one route-map text defines."
    (rmap,) = objects(text)["frr-route-map:lib"]["route-map"]
    (entry,) = rmap["entry"]
    return entry


def match(condition, value):
    return {"condition": condition, "rmap-match-condition": value}


def setting(action, value):
    return {"action": action, "rmap-set-action": value}


BGP = "frr-bgp-route-map:"


def test_the_match_clauses_of_route_maps():
    entry = entry_of(
        "route-map M permit 10\n"
        " match tag 4001\n"
        " match metric 30\n"
        " match community C exact-match\n"
        " match large-community L\n"
        " match source-vrf RED\n"
        " match ipv6 address prefix-list P6\n"
    )
    assert entry["match-condition"] == [
        match("frr-route-map:match-tag", {"tag": 4001}),
        match("frr-route-map:match-metric", {"metric": 30}),
        match(
            BGP + "match-community",
            {
                BGP
                + "comm-list": {
                    "comm-list-name": "C",
                    "comm-list-name-exact-match": True,
                }
            },
        ),
        match(
            BGP + "match-large-community",
            {BGP + "comm-list": {"comm-list-name": "L"}},
        ),
        match(BGP + "source-vrf", {BGP + "source-vrf": "RED"}),
        match("frr-route-map:ipv6-prefix-list", {"list-name": "P6"}),
    ]


def test_the_set_clauses_of_route_maps():
    entry = entry_of(
        "route-map M permit 10\n"
        " set metric-type type-1\n"
        " set origin incomplete\n"
        " set as-path prepend 200 300\n"
        " set weight 500\n"
        " set large-community 1:2:3 4:5:6 additive\n"
        " set large-comm-list LC delete\n"
        " set extcommunity rt 65000:100 10.0.0.1:2\n"
        " set ipv6 next-hop prefer-global\n"
    )
    assert entry["set-action"] == [
        setting(
            "frr-ospf-route-map:metric-type",
            {"frr-ospf-route-map:metric-type": "type-1"},
        ),
        setting(BGP + "set-origin", {BGP + "origin": "incomplete"}),
        setting(BGP + "as-path-prepend", {BGP + "prepend-as-path": "200 300"}),
        setting(BGP + "weight", {BGP + "weight": 500}),
        setting(
            BGP + "set-large-community",
            {BGP + "large-community-string": "1:2:3 4:5:6 additive"},
        ),
        setting(BGP + "large-comm-list-delete", {BGP + "comm-list-name": "LC"}),
        setting(
            BGP + "set-extcommunity-rt",
            {BGP + "extcommunity-rt": "65000:100 10.0.0.1:2"},
        ),
        setting(BGP + "ipv6-prefer-global", {BGP + "preference": True}),
    ]


def test_the_other_forms_of_set_clauses():
    entry = entry_of(
        "route-map M permit 10\n"
        " set as-path exclude 100\n"
        " set community none\n"
        " set large-comm-list delete LC\n"
        " set ipv6 next-hop global 2001:db8::1\n"
        " set ipv6 next-hop local fe80::1\n"
    )
    assert entry["set-action"] == [
        setting(BGP + "as-path-exclude", {BGP + "exclude-as-path": "100"}),
        setting(BGP + "set-community", {BGP + "community-none": True}),
        setting(BGP + "large-comm-list-delete", {BGP + "comm-list-name": "LC"}),
        setting(BGP + "ipv6-nexthop-global", {BGP + "ipv6-address": "2001:db8::1"}),
        setting("frr-route-map:ipv6-next-hop", {"ipv6-address": "fe80::1"}),
    ]


def test_a_route_target_that_is_not_one_is_refused():
    res = policy.read("route-map M permit 10\n set extcommunity rt 1:1 delete\n", "f")
    assert res.refusals == [(2, "set extcommunity rt 1:1 delete", policy.UNMAPPED)]


def test_comment_and_blank_lines_stay_in_a_route_map_entry():
    # vtysh stays in the route-map node over them, as in a file the
    # test library writes ("set metric-type type-1\n \n")
    entry = entry_of(
        "route-map M permit 10 \n"
        "set metric-type type-2\n"
        " \n"
        "!\n"
        "set metric 20 \n"
    )
    assert entry["set-action"] == [
        setting(
            "frr-ospf-route-map:metric-type",
            {"frr-ospf-route-map:metric-type": "type-2"},
        ),
        setting("frr-route-map:set-metric", {"value": 20}),
    ]


def test_a_prefix_list_takes_le_and_ge_in_either_order():
    doc = objects(
        "ip prefix-list P seq 5 permit 10.0.0.0/8 le 32 ge 24\n"
        "ip prefix-list P seq 10 permit 11.0.0.0/8 ge 24 le 32\n"
    )
    (plist,) = doc["frr-filter:lib"]["prefix-list"]
    lengths = {
        "ipv4-prefix-length-greater-or-equal": 24,
        "ipv4-prefix-length-lesser-or-equal": 32,
    }
    assert plist["entry"] == [
        dict(sequence=5, action="permit", **{"ipv4-prefix": "10.0.0.0/8"}, **lengths),
        dict(sequence=10, action="permit", **{"ipv4-prefix": "11.0.0.0/8"}, **lengths),
    ]


def test_well_known_communities_in_a_standard_list():
    doc = objects(
        "bgp community-list standard C permit graceful-shutdown 1:2 local-AS\n"
        "bgp community-list standard C deny internet\n"
    )
    (clist,) = doc["frr-bgp-policy:bgp-policy"]["community-list"]
    assert clist["entry"] == [
        {
            "sequence": 5,
            "action": "permit",
            "community": [{"global-admin": 1, "local-admin": 2}],
            "well-known": ["graceful-shutdown", "local-as"],
        },
        {
            "sequence": 10,
            "action": "deny",
            "community": [{"global-admin": 0, "local-admin": 0}],
        },
    ]
