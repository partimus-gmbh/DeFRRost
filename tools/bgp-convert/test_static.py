# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of static.py: classic static routes to frr-static.
python3 -m pytest.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffile  # noqa: E402
import static  # noqa: E402

SR = static.TOP


def converted(text):
    new, res = static.convert_text(text)
    assert res.refusals == [], res.refusals
    assert res.kept == [], res.kept
    assert new is not None
    return conffile.split_section(new)


def l3vpn(section, name="default"):
    for entry in section["frr-services:services"]["l3vpn"]:
        if entry["name"] == name:
            return entry
    raise KeyError(name)


def routes(section, name="default"):
    return l3vpn(section, name)[SR]["route"]


def one_route(line, name="default"):
    _, section = converted(line + "\n")
    out = routes(section, name)
    assert len(out) == 1
    return out[0]


@pytest.mark.parametrize(
    "line,route",
    [
        (
            "ip route 10.0.0.0/24 192.0.2.1",
            {"prefix": "10.0.0.0/24", "gateway": [{"address": "192.0.2.1"}]},
        ),
        (
            "ipv6 route 2001:db8::/64 2001:db8:1::1",
            {"prefix": "2001:db8::/64", "gateway": [{"address": "2001:db8:1::1"}]},
        ),
        (
            "ip route 10.0.0.0/24 2001:db8:1::1",
            {"prefix": "10.0.0.0/24", "gateway": [{"address": "2001:db8:1::1"}]},
        ),
        (
            "ip route 10.0.0.0/24 192.0.2.1 r1-eth0",
            {
                "prefix": "10.0.0.0/24",
                "gateway-on-interface": [
                    {"address": "192.0.2.1", "interface": "r1-eth0"}
                ],
            },
        ),
        (
            "ipv6 route 2001:db8::/64 fe80::1 r1-eth0",
            {
                "prefix": "2001:db8::/64",
                "gateway-on-interface": [
                    {"address": "fe80::1", "interface": "r1-eth0"}
                ],
            },
        ),
        (
            "ip route 10.0.0.0/24 r1-eth0",
            {"prefix": "10.0.0.0/24", "interface": [{"name": "r1-eth0"}]},
        ),
        ("ip route 10.0.0.0/24 blackhole", {"prefix": "10.0.0.0/24", "blackhole": {}}),
        ("ip route 10.0.0.0/24 Null0", {"prefix": "10.0.0.0/24", "blackhole": {}}),
        ("ip route 10.0.0.0/24 null0", {"prefix": "10.0.0.0/24", "blackhole": {}}),
        (
            "ip route 10.0.0.0/24 reject",
            {"prefix": "10.0.0.0/24", "blackhole": {"action": "reject"}},
        ),
        (
            "ipv6 route 2001:db8::/64 Null0",
            {"prefix": "2001:db8::/64", "blackhole": {}},
        ),
        # a mask becomes a prefix length, host bits go
        (
            "ip route 10.0.0.0 255.255.255.0 192.0.2.1",
            {"prefix": "10.0.0.0/24", "gateway": [{"address": "192.0.2.1"}]},
        ),
        (
            "ip route 10.0.0.1/24 192.0.2.1",
            {"prefix": "10.0.0.0/24", "gateway": [{"address": "192.0.2.1"}]},
        ),
        (
            "ipv6 route 2001:DB8:0::1/64 2001:DB8:1:0::1",
            {"prefix": "2001:db8::/64", "gateway": [{"address": "2001:db8:1::1"}]},
        ),
        # the CLI takes "ip" as an abbreviation of "ipv6" where only the
        # ipv6 route command reads the line
        (
            "ip route fc00:0:9::1/128 2001:db8:10::2",
            {"prefix": "fc00:0:9::1/128", "gateway": [{"address": "2001:db8:10::2"}]},
        ),
    ],
)
def test_kind(line, route):
    assert one_route(line) == route


@pytest.mark.parametrize(
    "options,settings",
    [
        ("200", {"distance": 200}),
        ("tag 7", {"tag": 7}),
        ("metric 9", {"metric": 9}),
        ("weight 3", {"weight": 3}),
        ("color 5", {"color": 5}),
        ("label 16001/16002", {"label": [16001, 16002]}),
        ("label 16001", {"label": [16001]}),
        ("bfd", {"bfd": {}}),
        ("bfd multi-hop", {"bfd": {"multi-hop": True}}),
        (
            "bfd multi-hop source 192.0.2.9",
            {"bfd": {"multi-hop": True, "source-address": "192.0.2.9"}},
        ),
        ("bfd source 192.0.2.9", {"bfd": {"source-address": "192.0.2.9"}}),
        ("bfd source 0.0.0.0", {"bfd": {}}),
        ("bfd multi-hop source 0.0.0.0", {"bfd": {"multi-hop": True}}),
        ("tag 7 250 metric 3", {"distance": 250, "metric": 3, "tag": 7}),
    ],
)
def test_gateway_option(options, settings):
    route = one_route("ip route 10.0.0.0/24 192.0.2.1 " + options)
    want = {"address": "192.0.2.1"}
    want.update(settings)
    assert route["gateway"] == [want]


def test_unspecified_ipv6_bfd_source_is_no_source():
    route = one_route("ipv6 route 2001:db8::/64 2001:db8:1::1 bfd source ::")
    assert route["gateway"] == [{"address": "2001:db8:1::1", "bfd": {}}]


def test_apply_unspecified_bfd_source_is_no_source():
    services = applied({}, "ip route 10.0.0.0/24 192.0.2.1 bfd source 0.0.0.0")
    assert by_name(services)[SR]["route"][0]["gateway"] == [
        {"address": "192.0.2.1", "bfd": {}}
    ]


def test_settings_in_schema_order():
    route = one_route(
        "ip route 10.0.0.0/24 192.0.2.1 bfd color 5 label 16001 weight 3 tag 7 metric 9 20"
    )
    assert list(route["gateway"][0]) == [
        "address",
        "distance",
        "metric",
        "tag",
        "weight",
        "label",
        "color",
        "bfd",
    ]


def test_onlink():
    route = one_route("ip route 10.0.0.0/24 192.0.2.1 r1-eth0 onlink")
    assert route["gateway-on-interface"] == [
        {"address": "192.0.2.1", "interface": "r1-eth0", "onlink": True}
    ]


def test_blackhole_settings():
    route = one_route("ip route 10.0.0.0/24 Null0 tag 4 250")
    assert route["blackhole"] == {"distance": 250, "tag": 4}


def test_segments():
    route = one_route(
        "ipv6 route 2001:db8::/64 sr0 segments fc00::1/fc00::2"
        " encap-behavior H_Encaps_Red encap-source fc00::9"
    )
    assert route["interface"] == [
        {
            "name": "sr0",
            "srv6": {
                "segment": ["fc00::1", "fc00::2"],
                "encap-behavior": "h-encaps-red",
                "encap-source": "fc00::9",
            },
        }
    ]
    route = one_route(
        "ip route 10.0.0.0/24 sr0 segments fc00::1 encap-behavior H_Encaps"
    )
    assert route["interface"][0]["srv6"] == {
        "segment": ["fc00::1"],
        "encap-behavior": "h-encaps",
    }


def test_ecmp_and_floating_blackhole():
    _, section = converted(
        "ip route 10.0.0.0/24 192.0.2.1\n"
        "ip route 10.0.0.0/24 192.0.2.2\n"
        "ip route 10.0.0.0/24 blackhole 250\n"
    )
    assert routes(section) == [
        {
            "prefix": "10.0.0.0/24",
            "blackhole": {"distance": 250},
            "gateway": [{"address": "192.0.2.1"}, {"address": "192.0.2.2"}],
        }
    ]


def test_link_local_on_two_links():
    route = one_route(
        "ipv6 route 2001:db8::/64 fe80::1 r1-eth0\n"
        "ipv6 route 2001:db8::/64 fe80::1 r1-eth1"
    )
    assert [e["interface"] for e in route["gateway-on-interface"]] == [
        "r1-eth0",
        "r1-eth1",
    ]


def test_table():
    _, section = converted("ip route 10.0.0.0/24 192.0.2.1 table 100\n")
    assert l3vpn(section)[SR] == {
        "table": [
            {
                "id": 100,
                "route": [
                    {"prefix": "10.0.0.0/24", "gateway": [{"address": "192.0.2.1"}]}
                ],
            }
        ]
    }


def test_source_specific():
    _, section = converted(
        "ipv6 route 2001:db8::/64 from 2001:db8:9::/48 2001:db8:1::1\n"
    )
    assert l3vpn(section)[SR] == {
        "source-specific-route": [
            {
                "prefix": "2001:db8::/64",
                "source-prefix": "2001:db8:9::/48",
                "gateway": [{"address": "2001:db8:1::1"}],
            }
        ]
    }


@pytest.mark.parametrize("source", ["::/0", "::0/0", "2001:db8::/0"])
def test_source_specific_from_everywhere_is_the_plain_route(source):
    _, section = converted(
        "ipv6 route 2001:db8::/64 2001:db8:1::2\n"
        "ipv6 route 2001:db8::/64 from %s 2001:db8:1::1\n" % source
    )
    assert l3vpn(section)[SR] == {
        "route": [
            {
                "prefix": "2001:db8::/64",
                "gateway": [{"address": "2001:db8:1::2"}, {"address": "2001:db8:1::1"}],
            }
        ]
    }


def test_apply_source_specific_from_everywhere_is_the_plain_route():
    services = applied({}, "ipv6 route 2001:db8::/64 from ::/0 2001:db8:1::1")
    assert by_name(services)[SR] == {
        "route": [
            {"prefix": "2001:db8::/64", "gateway": [{"address": "2001:db8:1::1"}]}
        ]
    }


def test_mroute():
    _, section = converted(
        "ip mroute 10.0.0.0/24 192.0.2.1 20\nip mroute 10.1.0.0/24 r1-eth0\n"
    )
    assert l3vpn(section)[SR] == {
        "multicast-route": [
            {
                "prefix": "10.0.0.0/24",
                "gateway": [{"address": "192.0.2.1", "distance": 20}],
            },
            {"prefix": "10.1.0.0/24", "interface": [{"name": "r1-eth0"}]},
        ]
    }


def test_all_lists_in_one_l3vpn():
    _, section = converted(
        "ip mroute 10.9.0.0/24 192.0.2.1\n"
        "ip route 10.0.0.0/24 192.0.2.1 table 7\n"
        "ipv6 route 2001:db8::/64 from 2001:db8:9::/48 2001:db8:1::1\n"
        "ip route 10.0.0.0/24 192.0.2.1\n"
    )
    assert list(l3vpn(section)[SR]) == [
        "route",
        "table",
        "source-specific-route",
        "multicast-route",
    ]


def test_vrf_option_and_block():
    _, section = converted(
        "ip route 10.0.0.0/24 192.0.2.1 vrf blue\n"
        "vrf red\n"
        " ip route 10.1.0.0/24 192.0.2.2\n"
        "exit-vrf\n"
        "ip route 10.2.0.0/24 192.0.2.3\n"
    )
    names = [e["name"] for e in section["frr-services:services"]["l3vpn"]]
    assert names == ["default", "blue", "red"]
    assert routes(section, "blue")[0]["prefix"] == "10.0.0.0/24"
    assert routes(section, "red")[0]["prefix"] == "10.1.0.0/24"
    assert routes(section)[0]["prefix"] == "10.2.0.0/24"


def test_vrf_block_stays():
    head, _ = converted(
        "vrf red\n ip route 10.1.0.0/24 192.0.2.2\n vni 100\nexit-vrf\n"
    )
    assert head.startswith("vrf red\n vni 100\nexit-vrf\n")


def test_long_vrf_name():
    name = "a-vrf-name-of-20-ch"
    _, section = converted("ip route 10.0.0.0/24 192.0.2.1 vrf %s\n" % name)
    assert l3vpn(section, name)["vrf"] == name


def test_nexthop_vrf():
    _, section = converted(
        "ip route 10.0.0.0/24 192.0.2.1 vrf blue nexthop-vrf default\n"
        "ip route 10.1.0.0/24 192.0.2.1 nexthop-vrf red\n"
        "ip route 10.2.0.0/24 r1-eth0 vrf blue nexthop-vrf blue\n"
    )
    assert routes(section, "blue")[0]["gateway"] == [
        {"address": "192.0.2.1", "l3vpn": "default"}
    ]
    assert routes(section)[0]["gateway"] == [{"address": "192.0.2.1", "l3vpn": "red"}]
    # the l3vpn of the next hop is made, with only its name
    assert l3vpn(section, "red") == {"name": "red"}
    # the route's own VRF is no leak
    assert routes(section, "blue")[1]["interface"] == [{"name": "r1-eth0"}]


def test_nexthop_vrf_names_the_l3vpn_of_the_vrf():
    text = (
        "ip route 10.1.0.0/24 192.0.2.1 nexthop-vrf red\n"
        "!\nyang-config json\n"
        + json.dumps(
            {"frr-services:services": {"l3vpn": [{"name": "t1", "vrf": "red"}]}},
            indent=2,
        )
        + "\n"
    )
    _, section = converted(text)
    assert routes(section)[0]["gateway"][0]["l3vpn"] == "t1"
    assert [e["name"] for e in section["frr-services:services"]["l3vpn"]] == [
        "default",
        "t1",
    ]


def test_bfd_profile_of_the_section():
    section = {"frr-bfd:bfd": {"profile": [{"name": "fast"}]}}
    text = (
        "ip route 10.0.0.0/24 192.0.2.1 bfd profile fast\n!\nyang-config json\n"
        + json.dumps(section, indent=2)
        + "\n"
    )
    _, out = converted(text)
    assert routes(out)[0]["gateway"][0]["bfd"] == {"profile": "fast"}
    assert out["frr-bfd:bfd"] == section["frr-bfd:bfd"]


def test_other_lines_stay():
    new, _ = static.convert_text(
        "hostname r1\n!\ninterface r1-eth0\n ip address 192.0.2.2/24\nexit\n!\n"
        "ip route 10.0.0.0/24 192.0.2.1\n!\nrouter ospf\nexit\n"
    )
    assert new.startswith(
        "hostname r1\n!\ninterface r1-eth0\n ip address 192.0.2.2/24\nexit\n!\n"
        "router ospf\nexit\n"
        "!\n! Static routes are in the tree below.\n!\nyang-config json\n"
    )


def test_short_family_keyword():
    "ipv is the CLI's abbreviation of ipv6, the only keyword it starts."
    assert one_route("ipv route 2001:db8::/64 Null0") == {
        "prefix": "2001:db8::/64",
        "blackhole": {},
    }
    services = {}
    static.apply_line(services, "ipv route 2001:db8::/64 2001:db8:1::1")
    assert by_name(services)[SR]["route"][0]["prefix"] == "2001:db8::/64"


def test_ambiguous_short_route_keyword_stays():
    """route and mroute are not the only keywords after ip that start ro or
    mr (router-id, multicast): the CLI refuses the short line, so it is no
    route and stays as it is."""
    new, res = static.convert_text("ip ro 10.0.0.0/24 Null0\n")
    assert new is None and res.refusals == [] and res.kept == []


def test_no_route_lines():
    new, res = static.convert_text("hostname r1\n!\nrouter ospf\nexit\n")
    assert new is None and res.refusals == [] and res.kept == []


def test_merge_into_section():
    section = {
        "frr-services:services": {
            "l3vpn": [
                {"name": "default", "frr-bgp:bgp": {"as": 65001}},
                {"name": "blue"},
            ]
        },
        "frr-router:router": {"forwarding": {"ipv4": True}},
    }
    text = (
        "ip route 10.0.0.0/24 192.0.2.1\n"
        "ip route 10.1.0.0/24 192.0.2.1 vrf blue\n"
        "!\n! BGP is the tree below (bgpd --model).\n!\nyang-config json\n"
        + json.dumps(section, indent=2)
        + "\n"
    )
    new, res = static.convert_text(text)
    assert res.refusals == [] and new is not None
    assert new.startswith(
        "!\n! BGP is the tree below (bgpd --model).\n!\nyang-config json\n"
    )
    assert new.count("yang-config json") == 1
    _, out = conffile.split_section(new)
    assert l3vpn(out)["frr-bgp:bgp"] == {"as": 65001}
    assert list(l3vpn(out)) == ["name", "frr-bgp:bgp", SR]
    assert routes(out, "blue")[0]["prefix"] == "10.1.0.0/24"
    assert out["frr-router:router"] == section["frr-router:router"]


def test_section_written_again():
    text = 'ip route 10.0.0.0/24 192.0.2.1\n!\nyang-config json\n{"frr-router:router": {}}\n'
    new, res = static.convert_text(text)
    assert res.refusals == []
    _, section = conffile.split_section(new)
    assert section["frr-router:router"] == {}
    assert new.endswith(json.dumps(section, indent=2) + "\n")


def test_next_hop_given_again():
    route = one_route(
        "ip route 10.0.0.0/24 192.0.2.1 tag 9000\n"
        "ip route 10.0.0.0/24 192.0.2.1 tag 10000 20"
    )
    assert route["gateway"] == [{"address": "192.0.2.1", "distance": 20, "tag": 10000}]
    route = one_route(
        "ip route 10.0.0.0/24 blackhole 200\nip route 10.0.0.0/24 reject 250"
    )
    assert route["blackhole"] == {"action": "reject", "distance": 250}


def test_section_with_static_routes_refused():
    section = {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    SR: {"route": [{"prefix": "10.9.0.0/24", "blackhole": {}}]},
                }
            ]
        }
    }
    text = (
        "ip route 10.0.0.0/24 192.0.2.1\n!\nyang-config json\n"
        + json.dumps(section, indent=2)
        + "\n"
    )
    new, res = static.convert_text(text)
    assert new is None
    assert res.refusals[0][2] == static.SECTION_HAS_STATIC


@pytest.mark.parametrize(
    "line,reason",
    [
        ("ip route 2001:db8::1 2001:db8::2", static.INVALID),
        ("ip route 10.0.0.0/24 192.0.2.1 bfd profile nowhere", static.NO_PROFILE),
        (
            "ip route 10.0.0.0/24 192.0.2.1 r1-eth0 onlink bfd multi-hop",
            static.MULTIHOP_ONLINK,
        ),
        (
            "ipv6 route 2001:db8::/64 fe80::1 r1-eth0 bfd multi-hop",
            static.MULTIHOP_LINK_LOCAL,
        ),
        ("ip route 10.0.0.0/24 192.0.2.1 bfd source 2001:db8::9", static.SOURCE_FAMILY),
        ("ipv6 route 2001:db8::/64 fe80::1", static.LINK_LOCAL),
        ("ip route 10.0.0.0/24 192.0.2.1 table 5 vrf blue", static.TABLE_VRF),
        ("ip route 10.0.0.0/24 blackhole label 16001", static.BLACKHOLE_LABEL),
        ("ip route 10.0.0.0/24 192.0.2.1 label 3", static.LABEL),
        ("ip route 10.0.0.0/24 192.0.2.1 label 16001/16001", static.LABEL),
        ("ip route 10.0.0.0/24 sr0 segments fc00::1/fc00::1", static.SEGMENT_TWICE),
        ("ip route 10.0.0.0/24 an-interface-name-too-long", static.IFNAME),
        ("ip route 10.0.0.0/24 192.0.2.1 Null0", static.NOT_READ),
        ("ip route 10.0.0.0/24 192.0.2.1 r1-eth0 frobnicate", static.NOT_READ),
    ],
)
def test_refused_line(line, reason):
    new, res = static.convert_text(line + "\n")
    assert new is None
    assert res.refusals == []
    assert [k[2] for k in res.kept] == [reason]
    assert res.kept[0][1] == line


@pytest.mark.parametrize(
    "lines,reason",
    [
        (
            ["ip route 10.0.0.0/24 blackhole", "ip route 10.0.0.0/24 192.0.2.1"],
            static.BLACKHOLE_MIXED,
        ),
        (
            [
                "ip route 10.0.0.0/24 blackhole 20 metric 3",
                "ip route 10.0.0.0/24 192.0.2.1 metric 3 20",
            ],
            static.BLACKHOLE_MIXED,
        ),
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1",
                "ip route 10.0.0.0/24 192.0.2.1 label 16001",
            ],
            static.TWICE,
        ),
        (
            ["ip route 10.0.0.0/24 192.0.2.1 bfd", "ip route 10.0.0.0/24 192.0.2.1"],
            static.TWICE,
        ),
        # a blackhole given again replaces the one before, the forwarding
        # next hop then shares its set
        (
            [
                "ip route 10.0.0.0/24 blackhole 250",
                "ip route 10.0.0.0/24 192.0.2.1",
                "ip route 10.0.0.0/24 reject",
            ],
            static.BLACKHOLE_MIXED,
        ),
    ],
)
def test_refused_route(lines, reason):
    new, res = static.convert_text("\n".join(lines) + "\n")
    assert new is None
    assert {k[2] for k in res.kept} == {reason}
    assert len(res.kept) == len(lines)


def test_refused_vrf_keeps_all_its_routes():
    text = (
        "ip route 10.0.0.0/24 192.0.2.1\n"
        "ip route 10.1.0.0/24 192.0.2.1 vrf blue\n"
        "ip route 10.2.0.0/24 192.0.2.1 bfd profile nowhere vrf blue\n"
    )
    new, res = static.convert_text(text)
    assert res.refusals == []
    assert [k[0] for k in res.kept] == [2, 3]
    assert res.kept_vrfs == {"blue"}
    head, section = conffile.split_section(new)
    assert head.startswith(
        "ip route 10.1.0.0/24 192.0.2.1 vrf blue\n"
        "ip route 10.2.0.0/24 192.0.2.1 bfd profile nowhere vrf blue\n"
    )
    assert [e["name"] for e in section["frr-services:services"]["l3vpn"]] == ["default"]


def test_static_sids_stay():
    text = (
        "segment-routing\n srv6\n  static-sids\n"
        "   sid fcbb:bbbb:1::/48 locator MAIN behavior uN\n  exit\n exit\nexit\n"
        "ip route 10.0.0.0/24 192.0.2.1\n"
    )
    head, _ = converted(text)
    assert "sid fcbb:bbbb:1::/48 locator MAIN behavior uN" in head


@pytest.mark.parametrize(
    "lines,pairs",
    [
        # one session, one route with a profile and one without
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd",
                "ip route 10.1.0.0/24 192.0.2.1 bfd profile p",
            ],
            1,
        ),
        # the unset interface matches any
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 r1-eth0 bfd",
                "ip route 10.1.0.0/24 192.0.2.1 bfd profile p",
            ],
            1,
        ),
        # an unset source matches any
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd multi-hop source 192.0.2.9",
                "ip route 10.1.0.0/24 192.0.2.1 bfd multi-hop",
            ],
            1,
        ),
        # two interfaces: two sessions
        (
            [
                "ipv6 route 2001:db8::/64 fe80::1 r1-eth0 bfd",
                "ipv6 route 2001:db8:1::/64 fe80::1 r1-eth1 bfd profile p",
            ],
            0,
        ),
        # single hop and multi-hop: two sessions
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd",
                "ip route 10.1.0.0/24 192.0.2.1 bfd multi-hop",
            ],
            0,
        ),
        # two sources: two sessions
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd multi-hop source 192.0.2.8",
                "ip route 10.1.0.0/24 192.0.2.1 bfd multi-hop source 192.0.2.9",
            ],
            0,
        ),
        # the same settings
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd",
                "ip route 10.1.0.0/24 192.0.2.1 bfd",
            ],
            0,
        ),
        # an unset interface against a set one, the same settings: the
        # tuples overlap
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 r1-eth0 bfd",
                "ip route 10.1.0.0/24 192.0.2.1 bfd",
            ],
            1,
        ),
        # an unset source against a set one, the same settings
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd multi-hop source 192.0.2.9",
                "ip route 10.1.0.0/24 192.0.2.1 bfd multi-hop",
            ],
            1,
        ),
        # a source only against an interface only
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 r1-eth0 bfd",
                "ip route 10.1.0.0/24 192.0.2.1 bfd source 192.0.2.9",
            ],
            1,
        ),
        # no interface against two: two pairs, the two interfaces are two
        # sessions
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd",
                "ip route 10.1.0.0/24 192.0.2.1 r1-eth0 bfd",
                "ip route 10.2.0.0/24 192.0.2.1 r1-eth1 bfd",
            ],
            2,
        ),
        # a multi-hop session has no interface: one tuple, the same settings
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 r1-eth0 bfd multi-hop",
                "ip route 10.1.0.0/24 192.0.2.1 bfd multi-hop",
            ],
            0,
        ),
        # a multi-hop session has no interface: one tuple, two profiles
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 r1-eth0 bfd multi-hop",
                "ip route 10.1.0.0/24 192.0.2.1 r1-eth1 bfd multi-hop profile p",
            ],
            1,
        ),
        # a source 0.0.0.0 is no source: one tuple
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd source 0.0.0.0",
                "ip route 10.1.0.0/24 192.0.2.1 bfd",
            ],
            0,
        ),
        # two next hop VRFs: two sessions
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd",
                "ip route 10.1.0.0/24 192.0.2.1 bfd profile p nexthop-vrf red",
            ],
            0,
        ),
        # the route's VRF is the next hop's VRF: one session
        (
            [
                "ip route 10.0.0.0/24 192.0.2.1 bfd nexthop-vrf red",
                "ip route 10.1.0.0/24 192.0.2.1 bfd profile p vrf red",
            ],
            1,
        ),
    ],
)
def test_bfd_session_pairs(lines, pairs):
    found = static.bfd_conflicts(static.read("\n".join(lines) + "\n"))
    assert len(found) == pairs


def by_name(services, name="default"):
    return next(e for e in services["l3vpn"] if e["name"] == name)


def applied(services, *lines):
    for line in lines:
        static.apply_line(services, line)
    return services


def test_apply_adds_into_the_l3vpn_of_the_vrf():
    services = {"l3vpn": [{"name": "t1", "vrf": "blue"}]}
    applied(
        services,
        "ip route 10.0.0.0/24 192.0.2.1",
        "ip route 10.0.0.0/24 192.0.2.2 20",
        "ip route 10.1.0.0/24 Null0 vrf blue",
    )
    assert by_name(services, "t1") == {
        "name": "t1",
        "vrf": "blue",
        SR: {"route": [{"prefix": "10.1.0.0/24", "blackhole": {}}]},
    }
    assert by_name(services) == {
        "name": "default",
        SR: {
            "route": [
                {
                    "prefix": "10.0.0.0/24",
                    "gateway": [
                        {"address": "192.0.2.1"},
                        {"address": "192.0.2.2", "distance": 20},
                    ],
                }
            ]
        },
    }


def test_apply_replaces_a_next_hop_given_again():
    services = applied(
        {}, "ip route 10.0.0.0/24 192.0.2.1 tag 5", "ip route 10.0.0.0/24 192.0.2.1 30"
    )
    assert by_name(services)[SR]["route"][0]["gateway"] == [
        {"address": "192.0.2.1", "distance": 30}
    ]


def test_apply_removes():
    services = applied(
        {},
        "ip route 10.0.0.0/24 192.0.2.1",
        "ip route 10.0.0.0/24 192.0.2.2",
        "ip route 10.1.0.0/24 192.0.2.1 table 10",
        "no ip route 10.0.0.0/24 192.0.2.1 20",
    )
    tree = by_name(services)[SR]
    assert tree["route"] == [
        {"prefix": "10.0.0.0/24", "gateway": [{"address": "192.0.2.2"}]}
    ]
    applied(
        services,
        "no ip route 10.0.0.0/24 192.0.2.2",
        "no ip route 10.1.0.0/24 192.0.2.1 table 10",
    )
    assert by_name(services) == {"name": "default"}


def test_apply_removes_the_blackhole():
    services = applied(
        {}, "ip route 10.0.0.0/24 blackhole", "no ip route 10.0.0.0/24 Null0"
    )
    assert by_name(services) == {"name": "default"}


@pytest.mark.parametrize(
    "route,removal",
    [
        ("ip route 10.0.0.0/24 blackhole", "no ip route 10.0.0.0/24 reject"),
        ("ip route 10.0.0.0/24 reject", "no ip route 10.0.0.0/24 blackhole"),
        ("ip route 10.0.0.0/24 reject", "no ip route 10.0.0.0/24 Null0"),
    ],
)
def test_apply_keeps_a_blackhole_of_another_action(route, removal):
    "The classic command refuses to remove a blackhole of another kind."
    services = applied({}, route)
    assert applied(services, removal) == applied({}, route)


def test_apply_removes_what_is_not_there():
    services = {"l3vpn": [{"name": "default"}]}
    applied(
        services,
        "no ip route 10.0.0.0/24 192.0.2.1",
        "no ip route 10.1.0.0/24 r1-eth0 vrf red",
    )
    assert services == {"l3vpn": [{"name": "default"}]}


def test_apply_leak_makes_the_l3vpn():
    services = applied({}, "ip route 10.0.0.0/24 192.0.2.1 nexthop-vrf red")
    assert by_name(services, "red") == {"name": "red"}
    assert by_name(services)[SR]["route"][0]["gateway"][0]["l3vpn"] == "red"


def test_apply_refuses():
    with pytest.raises(static.Refused):
        static.apply_line({}, "ip route 2001:db8::1 2001:db8::2")


def test_apply_takes_an_ipv6_prefix_under_ip_route():
    services = {}
    static.apply_line(services, "ip route 2001:db8::/64 2001:db8:1::1")
    assert by_name(services)[SR]["route"] == [
        {"prefix": "2001:db8::/64", "gateway": [{"address": "2001:db8:1::1"}]}
    ]


@pytest.mark.parametrize(
    "text,segments",
    [
        (
            "configure terminal\nip route 10.0.0.0/24 192.0.2.1\nend",
            [("routes", ["ip route 10.0.0.0/24 192.0.2.1"])],
        ),
        (
            "conf t\nrouter bgp 65001\n neighbor x remote-as 1\n"
            "no ip route 10.0.0.0/24 Null0\nip route 10.1.0.0/24 Null0\n"
            "interface r1-eth0\n shutdown",
            [
                ("cli", ["conf t", "router bgp 65001", " neighbor x remote-as 1"]),
                (
                    "routes",
                    ["no ip route 10.0.0.0/24 Null0", "ip route 10.1.0.0/24 Null0"],
                ),
                ("cli", ["conf t", "interface r1-eth0", " shutdown"]),
            ],
        ),
        (
            "configure\nvrf red\n ip route 10.0.0.0/24 192.0.2.1\n vni 10\nexit-vrf\n",
            [
                ("routes", ["ip route 10.0.0.0/24 192.0.2.1 vrf red"]),
                ("cli", ["configure", "vrf red", " vni 10", "exit-vrf"]),
            ],
        ),
        (
            "\n    configure terminal\n     vrf vrf1\n      ip route 10.0.0.0/24 blackhole\n"
            "     exit\n     vrf vrf2\n      ip route 10.0.0.0/24 blackhole\n     exit\n"
            "    exit\n",
            [
                (
                    "routes",
                    [
                        "ip route 10.0.0.0/24 blackhole vrf vrf1",
                        "ip route 10.0.0.0/24 blackhole vrf vrf2",
                    ],
                )
            ],
        ),
        ("show ip route", [("cli", ["show ip route"])]),
        (
            "configure\ninterface r1-eth0\n ip mroute r1-eth0 239.1.1.1 10.0.0.1",
            [
                (
                    "cli",
                    [
                        "configure",
                        "interface r1-eth0",
                        " ip mroute r1-eth0 239.1.1.1 10.0.0.1",
                    ],
                )
            ],
        ),
    ],
)
def test_split_config(text, segments):
    assert static.split_config(text) == segments
