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

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import classic  # noqa: E402
import conffile  # noqa: E402
import policy  # noqa: E402
import suite  # noqa: E402

# all_protocol_startup as it was in classic text, before its conversion
ALL_PROTOCOL = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "testdata", "all_protocol_startup"
)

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
    """r1 of all_protocol_startup without its filter-lists, which name
    as-path lists the router does not define."""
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


def test_all_protocol_startup_is_refused_by_its_undefined_as_path_lists():
    sres = suite.convert_suite(ALL_PROTOCOL)
    assert sres.refusals, "the suite was converted"
    assert sorted({(r[0], r[3]) for r in sres.refusals}) == [
        ("r1/bgpd.conf", policy.UNDEFINED % ("as-path-list", "bgp-filter-v4")),
        ("r1/bgpd.conf", policy.UNDEFINED % ("as-path-list", "bgp-filter-v6")),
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
    bgp = doc["frr-vrf:vrf"][0]["frr-bgp:bgp"]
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
    files = {
        rel: sres.outputs.get(rel) or (root / rel).read_text()
        for rel in ("r1/bgpd.conf", "r1/zebra.conf")
    }
    for rel in ("r1/bgpd.conf",):
        assert "route-map" not in files[rel], rel
        assert "prefix-list" not in files[rel], rel
    zebra = files["r1/zebra.conf"].split("\nyang-config json\n")[0]
    assert "route-map" not in zebra


def test_the_same_name_defined_differently_stops_the_conversion(tmp_path):
    root = all_protocol_copy(tmp_path)
    ospfd = root / "r1" / "ospfd.conf"
    ospfd.write_text(ospfd.read_text() + "route-map LIES deny 10\n match interface x\n")
    sres = suite.convert_suite(str(root))
    reasons = [r[3] for r in sres.refusals]
    # LIES of the suite is in the section of zebra.conf
    assert reasons == [
        policy.DIFFERS % ("route-map", "LIES", "r1/ospfd.conf", "r1/zebra.conf")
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
    return section(new)["frr-vrf:vrf"][0]["frr-bgp:bgp"]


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
        " distance 20 10.0.0.0/8 A\n",
        " address-family ipv6 multicast\n  table-map M\n",
        " address-family link-state link-state\n  neighbor 10.0.0.2 route-map M in\n",
    ):
        assert classic.POLICY_REASON in per_daemon_refusals(HEAD + line), line


def test_the_bindings_of_a_neighbor_in_the_vpn_families():
    for afi in ("ipv4", "ipv6"):
        lines = (
            "  neighbor 10.0.0.2 activate\n"
            "  neighbor 10.0.0.2 route-map M in\n"
            "  neighbor 10.0.0.2 route-map M out\n"
            "  neighbor 10.0.0.2 filter-list F in\n"
            "  neighbor 10.0.0.2 unsuppress-map M\n"
        )
        bgp = converted(HEAD + " address-family %s vpn\n" % afi + lines)
        af = bgp["neighbor"][0]["address-family"]["%s-vpn" % afi]
        assert {k: v for k, v in af.items() if k != "admin-state"} == {
            "import-route-map": "M",
            "export-route-map": "M",
            "import-as-path-list": "F",
            "unsuppress-route-map": "M",
        }
    bgp = converted(
        HEAD + " address-family ipv4 vpn\n  neighbor 10.0.0.2 prefix-list P out\n"
    )
    assert bgp["neighbor"][0]["address-family"]["ipv4-vpn"] == {
        "export-prefix-list": "P"
    }


CONDITION = "route-map C permit 10\n match ip address prefix-list P\n!\n"


def test_an_advertise_map_is_a_conditional_advertisement():
    for sense in ("exist", "non-exist"):
        bgp = converted(
            CONDITION
            + HEAD
            + " address-family ipv4 unicast\n"
            + "  neighbor 10.0.0.2 advertise-map C %s-map C\n" % sense
        )
        assert bgp["neighbor"][0]["address-family"]["ipv4-unicast"] == {
            "conditional-advertisement": {
                "advertise-route-map": "C",
                "condition": sense,
                "condition-route-map": "C",
            }
        }
    bgp = converted(
        CONDITION + HEAD + " address-family ipv4 vpn\n"
        "  neighbor 10.0.0.2 advertise-map C exist-map C\n"
    )
    assert "conditional-advertisement" in (
        bgp["neighbor"][0]["address-family"]["ipv4-vpn"]
    )


def test_an_advertise_map_takes_set_clauses_and_no_other_family():
    # bgpd announces the routes of a met condition as the advertise map sets them
    assert (
        binding_refusals(CONDITION, " neighbor 10.0.0.2 advertise-map M exist-map C\n")
        == []
    )
    # the condition map only decides: a set clause in it is not applied
    assert binding_refusals(
        CONDITION, " neighbor 10.0.0.2 advertise-map C exist-map M\n"
    ) == [
        policy.NOT_APPLIED % ("M", 10, "set metric 5", "bgp-condition"),
    ]
    assert binding_refusals(
        CONDITION,
        " address-family ipv4 flowspec\n"
        "  neighbor 10.0.0.2 advertise-map C exist-map C\n",
    ) == [classic.POLICY_REASON]


def test_import_vrf_route_map_is_the_import_route_map_of_the_leaking():
    head = "router bgp 1\n!\nrouter bgp 1 vrf red\n address-family ipv4 unicast\n"
    doc = section(
        conffile.convert_text(
            OBJECTS + head + "  import vrf route-map M\n  import vrf default\n"
        )[0]
    )
    red = doc["frr-vrf:vrf"][1]
    assert red["frr-bgp:bgp"]["address-family"]["ipv4-unicast"]["vpn-leaking"] == {
        "import-route-map": "M",
        "import-from-instance": [{"instance": "default"}],
    }
    # classic keeps one map for both forms: the later line replaces it
    doc = section(
        conffile.convert_text(
            OBJECTS
            + "route-map N permit 10\n"
            + head
            + "  route-map vpn import N\n  import vrf route-map M\n"
        )[0]
    )
    red = doc["frr-vrf:vrf"][1]
    leaking = red["frr-bgp:bgp"]["address-family"]["ipv4-unicast"]["vpn-leaking"]
    assert leaking["import-route-map"] == "M"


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
    (neighbor,) = doc["frr-vrf:vrf"][0]["frr-bgp:bgp"]["neighbor"]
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
    assert "frr-route-map:lib" in doc and "frr-vrf:vrf" in doc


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
    res = policy.read("route-map M permit 10\n set frobnicate 5\n", "f")
    assert res.refusals == [(2, "set frobnicate 5", policy.UNMAPPED)]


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


# a line of the old vtysh for each clause that no other test reads
LINES = {
    "match evpn default-route": ("evpn-default-route", {"evpn-default-route": [None]}),
    "match mac address MACS": ("mac-address-list", {"list-name": "MACS"}),
    "match evpn rd 65003:7": ("evpn-rd", {"route-distinguisher": "65003:7"}),
    "match ip route-source A4": ("ip-route-source", {"list-name": "A4"}),
    "match ip route-source prefix-list H4": (
        "ip-route-source-prefix-list",
        {"list-name": "H4"},
    ),
    "match origin igp": ("match-origin", {"origin": "igp"}),
    "match aspa upstream valid": (
        "aspa",
        {"aspa-direction": "upstream", "aspa-state": "valid"},
    ),
    "match vpn dataplane mpls": ("match-vpn-dataplane", {"vpn-dataplane": "mpls"}),
    "set table 100": ("table", {"table": 100}),
    "set distance 30": ("distance", {"distance": 30}),
    "set label-index 7": ("label-index", {"label-index": 7}),
    "set originator-id 192.0.2.9": ("originator-id", {"originator-id": "192.0.2.9"}),
    "set aggregator as 65003 192.0.2.9": (
        "aggregator",
        {"aggregator": {"aggregator-asn": 65003, "aggregator-address": "192.0.2.9"}},
    ),
    "set aggregator as 1.10 192.0.2.9": (
        "aggregator",
        {"aggregator": {"aggregator-asn": 65546, "aggregator-address": "192.0.2.9"}},
    ),
    "set vpnv4 next-hop 192.0.2.9": (
        "ipv4-vpn-address",
        {"ipv4-address": "192.0.2.9"},
    ),
    "set vpnv6 next-hop 2001:db8::9": (
        "ipv6-vpn-address",
        {"ipv6-address": "2001:db8::9"},
    ),
    "set ipv4 vpn next-hop 192.0.2.9": (
        "ipv4-vpn-address",
        {"ipv4-address": "192.0.2.9"},
    ),
    "set ipv6 vpn next-hop 2001:db8::9": (
        "ipv6-vpn-address",
        {"ipv6-address": "2001:db8::9"},
    ),
}
OTHER_LINES = {
    "match ip address prefix-len 24": (
        "frr-zebra-route-map:ipv4-prefix-length",
        {"frr-zebra-route-map:ipv4-prefix-length": 24},
    ),
    "match ipv6 address prefix-len 64": (
        "frr-zebra-route-map:ipv6-prefix-length",
        {"frr-zebra-route-map:ipv6-prefix-length": 64},
    ),
    "match ip next-hop prefix-len 24": (
        "frr-zebra-route-map:ipv4-next-hop-prefix-length",
        {"frr-zebra-route-map:ipv4-prefix-length": 24},
    ),
    "match source-instance 7": (
        "frr-zebra-route-map:source-instance",
        {"frr-zebra-route-map:source-instance": 7},
    ),
    "set src 2001:db8::9": (
        "frr-zebra-route-map:src-address",
        {"frr-zebra-route-map:ipv6-src-address": "2001:db8::9"},
    ),
    "set metric rtt": ("frr-route-map:set-metric", {"use-round-trip-time": True}),
    "set metric +rtt": ("frr-route-map:set-metric", {"add-round-trip-time": True}),
    "set metric -rtt": ("frr-route-map:set-metric", {"subtract-round-trip-time": True}),
}
for _line, (_clause, _value) in LINES.items():
    OTHER_LINES[_line] = (BGP + _clause, {BGP + k: v for k, v in _value.items()})


@pytest.mark.parametrize("line", OTHER_LINES)
def test_a_line_and_its_clause(line):
    entry = entry_of("route-map M permit 10\n %s\n" % line)
    clause, value = OTHER_LINES[line]
    if line.startswith("match"):
        assert entry["match-condition"] == [match(clause, value)]
    else:
        assert entry["set-action"] == [setting(clause, value)]


# clauses that were in the model alone, and what another clause is read for
NO_LINE = {BGP + "evpn-" + n for n in ("l2vni", "l3vni")}
NO_LINE |= {BGP + "set-evpn-" + n for n in ("l2vni", "l3vni")}
for _name in ("rt2-mpls-label1", "rt2-mpls-label2", "rt5-mpls-label"):
    NO_LINE |= {BGP + "evpn-" + _name, BGP + "set-evpn-" + _name}
NOT_ANY_MORE = ("probability 50", "script S")
NO_LINE |= {BGP + n for n in ("probability", "match-script")}
# vtysh gave these lines to two daemons
NO_LINE |= {"frr-ospf6-route-map:metric-type", "frr-zebra-route-map:source-protocol"}


@pytest.mark.parametrize("words", NOT_ANY_MORE)
def test_a_clause_that_is_gone_is_refused_at_its_line(words):
    res = policy.read("route-map M permit 10\n match %s\n" % words, "f")
    ((lineno, line, why),) = res.refusals
    assert (lineno, line) == (2, "match " + words)
    assert why == policy.NOT_ANY_MORE % words.split()[0]


@pytest.mark.parametrize(
    "clause, af", [("mac-address-list", "mac"), ("ip-route-source", "ipv4")]
)
def test_the_list_that_a_clause_of_the_model_names(clause, af):
    ref = policy._clause_ref(BGP + clause, {BGP + "list-name": "L"})
    assert ref == ("access-list", (af, "L"))


# a line for each of the other clauses
THE_REST = """
match interface eth0
match ip address A
match ip address prefix-list P
match ipv6 address A
match ipv6 address prefix-list P
match ip next-hop A
match ip next-hop prefix-list P
match ip next-hop type blackhole
match ipv6 next-hop A
match ipv6 next-hop prefix-list P
match ipv6 next-hop type blackhole
match ip next-hop address 192.0.2.9
match ipv6 next-hop address 2001:db8::9
match metric 7
match tag 7
match evpn route-type macip
match evpn vni 100
match source-vrf RED
match peer 192.0.2.9
match src-peer 192.0.2.9
match local-preference 100
match alias NAMED
match community C
match community-limit 5
match large-community L
match extcommunity E
match extcommunity-limit 5
match as-path PATHS
match as-path-count 5
match rpki valid
match rpki-extcommunity valid
match source-protocol static
match ip multicast-source 192.0.2.9
match ipv6 multicast-source 2001:db8::9
match ip multicast-group 239.1.1.1
match ipv6 multicast-group ff1e::1
match ip multicast-source prefix-list P
match ipv6 multicast-source prefix-list P
match ip multicast-group prefix-list P
match ipv6 multicast-group prefix-list P
match multicast-interface eth0
match multicast-source-interface eth0
set ip next-hop 192.0.2.9
set ip next-hop unchanged
set ipv6 next-hop local fe80::9
set ipv6 next-hop global 2001:db8::9
set ipv6 next-hop peer-address
set ipv6 next-hop prefer-global
set l3vpn next-hop encapsulation gre
set metric 7
set min-metric 7
set max-metric 7
set tag 7
set sr-te color 7
set local-preference 200
set weight 7
set origin igp
set atomic-aggregate
set aigp-metric 100
set as-path prepend 65003
set as-path replace any
set as-path exclude 65003
set community 65003:1
set comm-list C delete
set comm-list add C
set comm-list replace C
set large-community 65003:1:1
set large-comm-list L delete
set extended-comm-list E delete
set extcommunity rt 65003:1
set extcommunity soo 65003:1
set extcommunity nt 192.0.2.9:0
set extcommunity color 100
set extcommunity bandwidth 100
set extcommunity none
set extcommunity evpn rmac 02:00:00:00:00:01
set evpn gateway-ip ipv4 192.0.2.9
set evpn gateway-ip ipv6 2001:db8::9
set metric-type type-1
set forwarding-address 2001:db8::9
""".split(
    "\n"
)[
    1:-1
]


def test_every_clause_has_a_line():
    made = set()
    for line in list(OTHER_LINES) + THE_REST:
        entry = entry_of("route-map M permit 10\n %s\n" % line)
        for one in entry.get("match-condition", []) + entry.get("set-action", []):
            made.add(one.get("condition") or one.get("action"))
    rows, _ = policy.oldformat.clause_table()
    assert sorted(set(rows) - made) == sorted(NO_LINE)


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
        " set large-comm-list LC delete\n"
        " set large-community 1:2:3 4:5:6 additive\n"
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
        setting(BGP + "large-comm-list-delete", {BGP + "comm-list-name": "LC"}),
        setting(
            BGP + "set-large-community",
            {BGP + "large-community-string": "1:2:3 4:5:6 additive"},
        ),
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


def sets_of(lines):
    entry = entry_of("route-map M permit 10\n" + lines)
    return entry.get("set-action", []) + entry.get("match-condition", [])


def test_the_forms_the_schema_holds_are_mapped():
    RM = "frr-route-map:"
    for line, node in (
        (
            "set extcommunity bandwidth 100",
            setting(
                BGP + "set-extcommunity-lb",
                {
                    BGP
                    + "extcommunity-lb": {
                        "lb-type": "explicit-bandwidth",
                        "bandwidth": 100,
                    }
                },
            ),
        ),
        (
            "set extcommunity bandwidth 20 non-transitive",
            setting(
                BGP + "set-extcommunity-lb",
                {
                    BGP
                    + "extcommunity-lb": {
                        "lb-type": "explicit-bandwidth",
                        "bandwidth": 20,
                        "two-octet-as-specific": True,
                    }
                },
            ),
        ),
        (
            "set extcommunity bandwidth cumulative",
            setting(
                BGP + "set-extcommunity-lb",
                {BGP + "extcommunity-lb": {"lb-type": "cumulative-bandwidth"}},
            ),
        ),
        (
            "set extcommunity bandwidth num-multipaths",
            setting(
                BGP + "set-extcommunity-lb",
                {BGP + "extcommunity-lb": {"lb-type": "computed-bandwidth"}},
            ),
        ),
        (
            "set extcommunity none",
            setting(BGP + "set-extcommunity-none", {BGP + "extcommunity-none": True}),
        ),
        (
            "set ip next-hop 10.0.0.2",
            setting(RM + "ipv4-next-hop", {"ipv4-address": "10.0.0.2"}),
        ),
        (
            "set ip next-hop peer-address",
            setting(BGP + "set-ipv4-nexthop", {BGP + "ipv4-nexthop": "peer-address"}),
        ),
        (
            "set ip next-hop unchanged",
            setting(BGP + "set-ipv4-nexthop", {BGP + "ipv4-nexthop": "unchanged"}),
        ),
        (
            "set comm-list C delete",
            setting(BGP + "comm-list-delete", {BGP + "comm-list-name-delete": "C"}),
        ),
        (
            "set comm-list C add",
            setting(BGP + "comm-list-add", {BGP + "comm-list-name-add": "C"}),
        ),
        (
            "set extended-comm-list E delete",
            setting(BGP + "extended-comm-list-delete", {BGP + "comm-list-name": "E"}),
        ),
        (
            "set community 65001:1 no-export additive",
            setting(
                BGP + "set-community",
                {BGP + "community-string": "65001:1 no-export additive"},
            ),
        ),
        ("set tag 10", setting(RM + "set-tag", {"tag": 10})),
        ("set metric +5", setting(RM + "set-metric", {"add-metric": 5})),
        ("set metric -5", setting(RM + "set-metric", {"subtract-metric": 5})),
        ("set metric igp", setting(RM + "set-metric", {"use-igp": True})),
        ("set metric aigp", setting(RM + "set-metric", {"use-aigp": True})),
        (
            "set local-preference +10",
            setting(BGP + "set-local-preference", {BGP + "local-pref": "+10"}),
        ),
        (
            "set aigp-metric igp-metric",
            setting(BGP + "aigp-metric", {BGP + "aigp-metric": "igp-metric"}),
        ),
        (
            "set as-path replace any",
            setting(BGP + "as-path-replace", {BGP + "replace-as-path": "any"}),
        ),
        (
            "set extcommunity color 01:100",
            setting(
                BGP + "set-extcommunity-color", {BGP + "extcommunity-color": "01:100"}
            ),
        ),
        ("set sr-te color 1", setting(RM + "set-sr-te-color", {"policy": "1"})),
        (
            "set src 10.9.1.1",
            setting(
                "frr-zebra-route-map:src-address",
                {"frr-zebra-route-map:ipv4-src-address": "10.9.1.1"},
            ),
        ),
        (
            "match evpn vni 101",
            match(BGP + "evpn-vni", {BGP + "evpn-vni": 101}),
        ),
        (
            "match as-path AP",
            match(BGP + "as-path-list", {BGP + "list-name": "AP"}),
        ),
        (
            "match ip multicast-group prefix-list G",
            match(
                "frr-pim-route-map:ipv4-multicast-group-prefix-list",
                {"frr-pim-route-map:list-name": "G"},
            ),
        ),
    ):
        assert sets_of(" %s\n" % line) == [node], line


def test_cisco_forms_of_access_lists():
    doc = objects(
        "access-list A permit 10.0.14.0 0.0.0.255\n"
        "access-list A permit host 10.0.0.1\n"
        "access-list A seq 20 deny ip host 10.0.20.2 232.1.1.0 0.0.0.255\n"
        "access-list A seq 30 permit ip any any\n"
    )
    (acl,) = doc["frr-filter:lib"]["access-list"]
    assert acl["entry"] == [
        {
            "sequence": 5,
            "action": "permit",
            "network": {"address": "10.0.14.0", "mask": "0.0.0.255"},
        },
        {"sequence": 10, "action": "permit", "host": "10.0.0.1"},
        {
            "sequence": 20,
            "action": "deny",
            "host": "10.0.20.2",
            "destination-network": {"address": "232.1.1.0", "mask": "0.0.0.255"},
        },
        {
            "sequence": 30,
            "action": "permit",
            "source-any": [None],
            "destination-any": [None],
        },
    ]


def test_sets_whose_result_depends_on_their_order_are_refused():
    res = policy.read(
        "route-map M permit 10\n"
        " set community 1:1 additive\n"
        " set comm-list C delete\n"
        "route-map N permit 10\n"
        " set comm-list C delete\n"
        " set community 1:1 additive\n",
        "r1/frr.conf",
    )
    assert res.refusals == [
        (
            3,
            "set comm-list C delete",
            policy.ORDER % ("r1/frr.conf", "M", 10, "set community 1:1 additive"),
        )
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


def test_an_entry_entered_twice_is_one_entry_with_the_later_action():
    entry = entry_of(
        "route-map M permit 10\n"
        " set metric 5\n"
        "!\n"
        "route-map M deny 10\n"
        " set tag 1\n"
    )
    assert entry["action"] == "deny"
    assert entry["set-action"] == [
        setting("frr-route-map:set-metric", {"value": 5}),
        setting("frr-route-map:set-tag", {"tag": 1}),
    ]


def test_a_second_line_of_one_kind_replaces_the_first():
    entry = entry_of(
        "route-map M permit 10\n"
        " match ip address prefix-list P\n"
        " set extcommunity color 1\n"
        " set metric 5\n"
        " set extcommunity color 2\n"
        " match ip address prefix-list Q\n"
        "ip prefix-list P seq 5 permit any\n"
        "ip prefix-list Q seq 5 permit any\n"
    )
    assert entry["set-action"] == [
        setting("frr-route-map:set-metric", {"value": 5}),
        setting(BGP + "set-extcommunity-color", {BGP + "extcommunity-color": "2"}),
    ]
    assert entry["match-condition"] == [
        match("frr-route-map:ipv4-prefix-list", {"list-name": "Q"}),
    ]


def test_a_replaced_clause_names_no_list_and_has_no_order():
    res = policy.read(
        "route-map M permit 10\n"
        " match ip address prefix-list GONE\n"
        " set community 1:1 additive\n"
        " set comm-list C delete\n"
        " set community 2:2 additive\n"
        " match ip address prefix-list P\n"
        " call A\n"
        " call B\n",
        "f",
    )
    # the replaced community set no longer runs before the delete
    assert res.refusals == []
    (obj,) = res.objects.values()
    assert sorted(obj.refs, key=str) == [
        ("community-list", "C"),
        ("prefix-list", ("ipv4", "P")),
        ("route-map", "B"),
    ]


def test_continue_is_on_match_goto():
    entry = entry_of("route-map M permit 10\ncontinue 20\n")
    assert entry["exit-policy"] == "goto" and entry["goto-value"] == 20


def test_an_unindented_entry_line_the_converter_does_not_map_is_refused():
    res = policy.read("route-map M permit 10\nset frobnicate 5\nno set metric\n", "f")
    assert res.refusals == [
        (2, "set frobnicate 5", policy.UNMAPPED),
        (3, "no set metric", policy.UNMAPPED),
    ]
    assert res.lines == {1, 2, 3}


def test_prefix_and_access_list_lines_it_cannot_read_are_refused():
    for line in (
        "ip prefix-list sequence-number",
        "ip prefix-list P",
        "ipv6 prefix-list P",
        "access-list A",
        "mac access-list A",
    ):
        res = policy.read(line + "\n", "f")
        assert [r[:2] for r in res.refusals] == [(1, line)], line
        assert res.refusals[0][2].startswith(policy.UNMAPPED)
        assert res.lines == {1}


PIM = "frr-pim-route-map:"


def test_the_remaining_forms_the_schema_holds_are_mapped():
    RM = "frr-route-map:"
    for line, node in (
        ("match alias A", match(BGP + "match-alias", {BGP + "alias": "A"})),
        (
            "match extcommunity E any",
            match(
                BGP + "match-extcommunity",
                {
                    BGP
                    + "comm-list": {"comm-list-name": "E", "comm-list-name-any": True}
                },
            ),
        ),
        (
            "match community C any",
            match(
                BGP + "match-community",
                {
                    BGP
                    + "comm-list": {"comm-list-name": "C", "comm-list-name-any": True}
                },
            ),
        ),
        (
            "match aspa upstream valid",
            match(
                BGP + "aspa",
                {BGP + "aspa-direction": "upstream", BGP + "aspa-state": "valid"},
            ),
        ),
        (
            "match evpn route-type 5",
            match(BGP + "evpn-route-type", {BGP + "evpn-route-type": "prefix"}),
        ),
        (
            "match evpn route-type macip",
            match(BGP + "evpn-route-type", {BGP + "evpn-route-type": "macip"}),
        ),
        (
            "match ip multicast-source 10.0.0.1",
            match(
                PIM + "ipv4-multicast-source",
                {PIM + "ipv4-multicast-source-address": "10.0.0.1"},
            ),
        ),
        (
            "match ipv6 multicast-group ff05::1",
            match(
                PIM + "ipv6-multicast-group",
                {PIM + "ipv6-multicast-group-address": "ff05::1"},
            ),
        ),
        (
            "match ip multicast-source prefix-list P",
            match(PIM + "ipv4-multicast-source-prefix-list", {PIM + "list-name": "P"}),
        ),
        (
            "match multicast-interface eth0",
            match(PIM + "multicast-interface", {PIM + "multicast-interface": "eth0"}),
        ),
        ("match peer local", match(BGP + "peer", {BGP + "peer-local": True})),
        (
            "match peer 10.0.0.1",
            match(BGP + "peer", {BGP + "peer-ipv4-address": "10.0.0.1"}),
        ),
        ("match peer r3", match(BGP + "peer", {BGP + "peer-interface": "r3"})),
        (
            "match src-peer 2001:db8::1",
            match(BGP + "src-peer", {BGP + "src-peer-ipv6-address": "2001:db8::1"}),
        ),
        (
            "match ipv6 next-hop nh1",
            match(RM + "ipv6-next-hop-list", {"list-name": "nh1"}),
        ),
        (
            "match ip next-hop prefix-list P",
            match(RM + "ipv4-next-hop-prefix-list", {"list-name": "P"}),
        ),
        (
            "match ipv6 next-hop 2001:db8::1",
            match(BGP + "ipv6-nexthop", {BGP + "ipv6-address": "2001:db8::1"}),
        ),
        (
            "match ip next-hop address 10.0.0.1",
            match(BGP + "ipv4-nexthop", {BGP + "ipv4-address": "10.0.0.1"}),
        ),
        (
            "match ip next-hop type blackhole",
            match(RM + "ipv4-next-hop-type", {"ipv4-next-hop-type": "blackhole"}),
        ),
        (
            "match source-protocol static",
            match(BGP + "source-protocol", {BGP + "source-protocol": "static"}),
        ),
        ("match tag untagged", match(RM + "match-tag", {"tag": 0})),
        ("set tag untagged", setting(RM + "set-tag", {"tag": 0})),
        (
            "set extcommunity soo 1.1.1.1:1 2:2",
            setting(
                BGP + "set-extcommunity-soo",
                {BGP + "extcommunity-soo": "1.1.1.1:1 2:2"},
            ),
        ),
        (
            "set extcommunity nt 1.1.1.1:0",
            setting(
                BGP + "set-extcommunity-nt", {BGP + "extcommunity-nt": "1.1.1.1:0"}
            ),
        ),
        (
            "set as-path exclude as-path-access-list A",
            setting(
                BGP + "as-path-exclude",
                {BGP + "exclude-as-path": "as-path-access-list A"},
            ),
        ),
        (
            "set as-path prepend 1.4 65000",
            setting(BGP + "as-path-prepend", {BGP + "prepend-as-path": "1.4 65000"}),
        ),
        ("set aigp 10", setting(BGP + "aigp-metric", {BGP + "aigp-metric": "10"})),
        (
            "set as-path exclude all",
            setting(BGP + "as-path-exclude", {BGP + "exclude-as-path": "all"}),
        ),
        (
            "set as-path prepend last-as 3",
            setting(BGP + "as-path-prepend", {BGP + "last-as": 3}),
        ),
        (
            "set comm-list add  C",
            setting(BGP + "comm-list-add", {BGP + "comm-list-name-add": "C"}),
        ),
        (
            "set atomic-aggregate",
            setting(BGP + "atomic-aggregate", {BGP + "atomic-aggregate": [None]}),
        ),
        (
            "set evpn gateway-ip ipv4 10.0.0.1",
            setting(
                BGP + "set-evpn-gateway-ip-ipv4",
                {BGP + "evpn-gateway-ip-ipv4": "10.0.0.1"},
            ),
        ),
        (
            "set l3vpn next-hop encapsulation gre",
            setting(
                BGP + "set-l3vpn-nexthop-encapsulation",
                {BGP + "l3vpn-nexthop-encapsulation": "gre"},
            ),
        ),
        (
            "set ipv6 vpn next-hop 2001:db8::1",
            setting(BGP + "ipv6-vpn-address", {BGP + "ipv6-address": "2001:db8::1"}),
        ),
        (
            "set ip vpn next-hop 10.0.0.1",
            setting(BGP + "ipv4-vpn-address", {BGP + "ipv4-address": "10.0.0.1"}),
        ),
        (
            "set comm-list delete C",
            setting(BGP + "comm-list-delete", {BGP + "comm-list-name-delete": "C"}),
        ),
        (
            "set extended-comm-list delete E",
            setting(BGP + "extended-comm-list-delete", {BGP + "comm-list-name": "E"}),
        ),
        ("set min-metric 7", setting(RM + "set-min-metric", {"min-metric": 7})),
        ("set max-metric 9", setting(RM + "set-max-metric", {"max-metric": 9})),
        (
            "set forwarding-address 2001:db8::1",
            setting(
                "frr-ospf6-route-map:forwarding-address",
                {"frr-ospf6-route-map:ipv6-address": "2001:db8::1"},
            ),
        ),
    ):
        assert sets_of(" %s\n" % line) == [node], line


def test_the_remaining_lists_the_schema_holds_are_mapped():
    doc = objects(
        "bgp community-list 1 seq 5 permit 65001:1\n"
        "bgp large-community-list 100 seq 5 permit _1_\n"
        "bgp extcommunity-list standard E seq 5 permit rt 65001:1 soo 1.1.1.1:2\n"
        "bgp extcommunity-list 2 seq 10 permit rt 4200000000:3\n"
        "bgp extcommunity-list expanded X permit 65001:.*\n"
        "bgp community alias 65001:1 one\n"
        "bgp community alias 65001:1:1 large-one\n"
    )[policy.BGP_POLICY]
    assert doc["community-list"] == [
        {
            "name": "1",
            "type": "standard",
            "entry": [
                {
                    "sequence": 5,
                    "action": "permit",
                    "community": [{"global-admin": 65001, "local-admin": 1}],
                }
            ],
        }
    ]
    assert doc["large-community-list"][0]["type"] == "expanded"
    assert doc["extended-community-list"] == [
        {
            "name": "2",
            "type": "standard",
            "entry": [
                {
                    "sequence": 10,
                    "action": "permit",
                    "route-target": {
                        "as4": [{"global-admin": 4200000000, "local-admin": 3}]
                    },
                }
            ],
        },
        {
            "name": "E",
            "type": "standard",
            "entry": [
                {
                    "sequence": 5,
                    "action": "permit",
                    "route-target": {
                        "as2": [{"global-admin": 65001, "local-admin": 1}]
                    },
                    "route-origin": {
                        "ipv4": [{"global-admin": "1.1.1.1", "local-admin": 2}]
                    },
                }
            ],
        },
        {
            "name": "X",
            "type": "expanded",
            "entry": [{"sequence": 5, "action": "permit", "regex": "65001:.*"}],
        },
    ]
    assert doc["community-alias"] == [
        {"global-admin": 65001, "local-admin": 1, "alias": "one"}
    ]
    assert doc["large-community-alias"] == [
        {
            "global-admin": 65001,
            "local-data-1": 1,
            "local-data-2": 1,
            "alias": "large-one",
        }
    ]


def test_the_colors_of_an_extended_community_list_keep_their_bits():
    doc = objects(
        "bgp extcommunity-list standard C seq 5 permit color 00:100\n"
        "bgp extcommunity-list standard C seq 10 permit color 11:4294967295\n"
        "bgp extcommunity-list standard C seq 15 permit rt 65001:1 color 100\n"
        "bgp extcommunity-list standard C seq 20 deny color 0 color 1:7\n"
    )[policy.BGP_POLICY]
    entries = doc["extended-community-list"][0]["entry"]
    assert [e.get("color") for e in entries] == [
        [{"co-bits": 0, "value": 100}],
        [{"co-bits": 3, "value": 4294967295}],
        # bgpd reads a color without its bits as one with the bits 01
        [{"co-bits": 1, "value": 100}],
        [{"co-bits": 0, "value": 0}, {"co-bits": 1, "value": 7}],
    ]
    assert entries[2]["route-target"] == {
        "as2": [{"global-admin": 65001, "local-admin": 1}]
    }
    for value in ("2:1", "100:1", "01:4294967296", "01:", "x"):
        res = policy.read(
            "bgp extcommunity-list standard C permit color %s\n" % value, "f"
        )
        assert res.refusals, value


def test_cisco_forms_of_ipv6_access_lists_and_exact_match():
    doc = objects(
        "ipv6 access-list A seq 5 permit ff05::1 ::ffff\n"
        "ipv6 access-list A seq 10 permit host 2001:db8::1\n"
        "ipv6 access-list A seq 15 deny ipv6 any host 2001:db8::2\n"
        "access-list B seq 5 permit 10.0.0.0/8 exact-match\n"
        "access-list B seq 10 permit 10.0.0.1\n"
    )[policy.FILTER]["access-list"]
    doc = sorted(doc, key=lambda a: a["name"])
    assert doc[0]["entry"] == [
        {
            "sequence": 5,
            "action": "permit",
            "ipv6-network": {"address": "ff05::1", "mask": "::ffff"},
        },
        {"sequence": 10, "action": "permit", "ipv6-host": "2001:db8::1"},
        {
            "sequence": 15,
            "action": "deny",
            "ipv6-source-any": [None],
            "ipv6-destination-host": "2001:db8::2",
        },
    ]
    assert doc[1]["entry"] == [
        {
            "sequence": 5,
            "action": "permit",
            "ipv4-prefix": "10.0.0.0/8",
            "ipv4-exact-match": True,
        },
        {"sequence": 10, "action": "permit", "host": "10.0.0.1"},
    ]


def test_the_forms_the_schema_does_not_hold_are_refused():
    for text in (
        "bgp extcommunity-list standard E permit nt 1.1.1.1:0\n",
        "bgp extcommunity-list standard E permit 65001:1\n",
    ):
        res = policy.read(text, "f")
        assert res.refusals and res.refusals[0][2].startswith(policy.UNMAPPED), text


def test_a_list_a_set_clause_deletes_from_is_an_extended_community_list():
    res = policy.read("route-map M permit 10\n set extended-comm-list E delete\n", "f")
    (obj,) = res.objects.values()
    assert obj.refs == [("extended-community-list", "E")]


def test_the_run_time_forms_the_schema_holds_are_mapped():
    for line, node in (
        (
            "match community-limit 3",
            match(BGP + "match-community-limit", {BGP + "community-limit": 3}),
        ),
        (
            "match extcommunity-limit 1024",
            match(BGP + "match-extcommunity-limit", {BGP + "extcommunity-limit": 1024}),
        ),
        (
            "match as-path-count 2",
            match(BGP + "match-as-path-count", {BGP + "as-path-count": 2}),
        ),
        ("match rpki invalid", match(BGP + "rpki", {BGP + "rpki": "invalid"})),
        (
            "match rpki-extcommunity notfound",
            match(BGP + "rpki-extcommunity", {BGP + "rpki-extcommunity": "notfound"}),
        ),
        (
            "match local-preference 40",
            match(BGP + "match-local-preference", {BGP + "local-preference": 40}),
        ),
        (
            "set extcommunity evpn rmac 02:00:00:00:00:0A",
            setting(
                BGP + "set-extcommunity-evpn-rmac",
                {BGP + "extcommunity-evpn-rmac": "02:00:00:00:00:0A"},
            ),
        ),
        (
            "set local-pref 50",
            setting(BGP + "set-local-preference", {BGP + "local-pref": "50"}),
        ),
        (
            "set local 50",
            setting(BGP + "set-local-preference", {BGP + "local-pref": "50"}),
        ),
        (
            "set aigp-metric +1",
            setting(BGP + "aigp-metric", {BGP + "aigp-metric": "+1"}),
        ),
        (
            "set aigp-m 10",
            setting(BGP + "aigp-metric", {BGP + "aigp-metric": "10"}),
        ),
        (
            "match multicast-source-interface r1-eth0",
            match(
                PIM + "multicast-source-interface",
                {PIM + "multicast-source-interface": "r1-eth0"},
            ),
        ),
    ):
        assert sets_of(" %s\n" % line) == [node], line


def test_values_the_schema_does_not_hold_are_refused_with_its_range():
    for line, reason in (
        ("match community-limit 1025", "community-limit 0..1024"),
        ("match extcommunity-limit 65535", "extcommunity-limit 0..1024"),
        ("match as-path-count 256", "as-path-count 0..255"),
    ):
        res = policy.read("route-map M permit 10\n %s\n" % line, "f")
        assert res.refusals == [(2, line, policy.SCHEMA_RANGE % reason)], line
    for line in ("set aigp-metric -1", "set extcommunity evpn rmac 0200.0000.000a"):
        res = policy.read("route-map M permit 10\n %s\n" % line, "f")
        assert [r[:2] for r in res.refusals] == [(2, line)], line


def test_the_bindings_of_model_data_are_those_of_its_text():
    import model

    text = OBJECTS + (
        "route-map S permit 10\n"
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " address-family ipv4 unicast\n"
        "  neighbor 10.0.0.2 route-map M in\n"
        "  neighbor 10.0.0.2 route-map M out\n"
        "  neighbor 10.0.0.2 prefix-list P in\n"
        "  neighbor 10.0.0.2 distribute-list A out\n"
        "  neighbor 10.0.0.2 filter-list F in\n"
        "  neighbor 10.0.0.2 unsuppress-map M\n"
        "  neighbor 10.0.0.2 default-originate route-map M\n"
        "  neighbor 10.0.0.2 advertise-map S non-exist-map C\n"
        "  network 10.1.0.0/16 route-map M\n"
        "  aggregate-address 10.2.0.0/16 route-map M suppress-map S\n"
        "  redistribute connected route-map M\n"
        "  redistribute static metric 7 route-map M\n"
        "  table-map M\n"
        "  route-map vpn import M\n"
        "  route-map vpn export M\n"
        " exit-address-family\n"
        " address-family ipv6 multicast\n"
        "  neighbor 10.0.0.2 activate\n"
        "  neighbor 10.0.0.2 prefix-list P6 out\n"
        " exit-address-family\n"
        " address-family ipv4 vpn\n"
        "  neighbor 10.0.0.2 route-map C out\n"
        " exit-address-family\n"
        "router bgp 1 vrf V\n"
        " address-family ipv4 unicast\n"
        "  redistribute connected route-map S\n"
    )
    res = classic.read(text)
    assert res.refusals == [], res.refusals
    refs = sorted({r[2:] for r in res.refs}, key=str)
    assert len(refs) >= 12
    doc = model.document(res)
    assert sorted({r[2:] for r in model.bindings(doc)}, key=str) == refs


ZEBRA = "frr-zebra-route-map:"
SOURCE = "route-map M permit 10\n match source-protocol static\n"


def test_source_protocol_is_the_clause_of_the_daemon_of_its_file():
    def conditions(path, text=SOURCE):
        res = policy.read(text, path)
        assert res.refusals == [], res.refusals
        (obj,) = res.objects.values()
        return obj.data["entry"][0]["match-condition"]

    zebra = match(ZEBRA + "source-protocol", {ZEBRA + "source-protocol": "static"})
    bgp = match(BGP + "source-protocol", {BGP + "source-protocol": "static"})
    assert conditions("r1/zebra.conf") == [zebra]
    assert conditions("r1/bgpd.conf") == [bgp]
    # vtysh gives the line to bgpd and zebra: the map zebra binds decides
    assert conditions("r1/frr.conf") == [bgp]
    assert conditions("") == [bgp]
    assert conditions("r1/frr.conf", SOURCE + "ip protocol ospf route-map M\n") == [
        zebra
    ]
    res = policy.read(SOURCE, "r1/ospfd.conf")
    assert res.refusals == [(2, "match source-protocol static", policy.NO_CLAUSE)]


def test_source_protocol_of_a_map_bgp_and_zebra_bind_is_refused():
    text = (
        SOURCE
        + "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n"
        + " address-family ipv4 unicast\n  neighbor 10.0.0.2 route-map M in\n"
        + "exit\n"
        + "vrf V\n ip protocol bgp route-map M\nexit-vrf\n"
    )
    new, fres = conffile.convert_text(text, "r1/frr.conf")
    assert new is None
    assert [r[2] for r in fres.refusals] == [policy.SHARED_SOURCE % ("M", 10)]


def test_a_run_time_source_protocol_on_a_map_zebra_binds_is_zebras():
    import policyedit

    state = policyedit.State(
        policy.modules(policy.read("route-map M permit 10\n", "").objects),
        zebra_maps={"M"},
    )
    ops, _ = policyedit.split(
        ["configure terminal", "route-map M permit 10", " match source-protocol bgp"],
        True,
    )
    edits, _ = state.apply(ops)
    assert "frr-zebra-route-map:source-protocol" in str(edits)


RM_ = "frr-route-map:"


def test_clauses_of_one_classic_rule_replace_each_other_whatever_identity():
    address = setting(RM_ + "ipv4-next-hop", {"ipv4-address": "10.0.0.1"})
    peer = setting(BGP + "set-ipv4-nexthop", {BGP + "ipv4-nexthop": "peer-address"})
    assert sets_of(" set ip next-hop 10.0.0.1\n set ip next-hop peer-address\n") == [
        peer
    ]
    assert sets_of(" set ip next-hop peer-address\n set ip next-hop 10.0.0.1\n") == [
        address
    ]
