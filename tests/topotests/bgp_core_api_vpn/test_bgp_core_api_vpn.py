# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the VPN configuration commands of bgpd answer and change, command by
command: every refusal a command can give from the CLI with its exact
text, vtysh's exit status and an unchanged running configuration, and the
line an accepted command leaves in the running configuration.

The tests pin today's behaviour, the odd parts included, so that a change
of the code behind the commands shows here. Each table is a list of steps
(context, command, status, answer, lines): the command is given in the
context, vtysh exits with status and prints answer. lines is None for a
step that must leave the running configuration as it was, or the lines
that must be in it afterwards ("-" in front: must not be in it).
"""

import functools
import json

import pytest
from lib import topotest
from lib.mgmt_edit import config_answer
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd]

DEF = "router bgp 65001\n"
RED = "router bgp 65001 vrf RED\n"
R4 = RED + "address-family ipv4 unicast\n"
R6 = RED + "address-family ipv6 unicast\n"
D4 = DEF + "address-family ipv4 unicast\n"
D6 = DEF + "address-family ipv6 unicast\n"
V4 = DEF + "address-family ipv4 vpn\n"
V6 = DEF + "address-family ipv6 vpn\n"
SR = DEF + "segment-routing srv6\n"
RM = "route-map RM1 permit 10\n"

NO_VPN = "% error: Please unconfigure import vrf commands before using vpn commands"
NO_VRF = (
    "% error: Please unconfigure vpn to vrf commands before using import vrf commands"
)
IDX = "it's already configured as idx-mode."
AUTO = "it's already configured as auto-mode."
EXPLICIT = "it's already configured as explicit-mode."
PER_VRF = [
    "sid vpn per-vrf sid and per-af sid are mutually exclusive",
    "Failed: per-vrf sid is configured. Remove per-vrf sid before configuring per-af sid",
]
PER_AF = [
    "per-vrf sid and per-af sid are mutually exclusive",
    "Failed: per-af sid is configured. Remove per-af sid before configuring per-vrf sid",
]
UNICAST = [
    "sid export is configured on unicast",
    "Remove it before configuring sid vpn",
]
NOPE = "The route-map 'NOPE' does not exist."
MALFORMED = "Malformed community-list value"
UNKNOWN = "% [BGP] Unknown command: "

# The commands between a VRF and the VPN table are refused while the
# address family imports from a VRF.
VPN_COMMANDS = [
    "rd vpn export 65001:1",
    "no rd vpn export 65001:1",
    "label vpn export 100",
    "no label vpn export",
    "label vpn export allocation-mode per-nexthop",
    "no label vpn export allocation-mode per-vrf",
    "sid vpn export auto",
    "no sid vpn export auto",
    "nexthop vpn export 10.0.0.9",
    "no nexthop vpn export",
    "rt vpn both 65001:1",
    "no rt vpn both 65001:1",
    "route-map vpn import RM1",
    "no route-map vpn import RM1",
    "rt redirect import 65001:1",
    "no rt redirect import 65001:1",
]

EXCLUSION = (
    [(R4, "import vrf BLUE", 0, [], ["import vrf BLUE"])]
    + [(R4, cmd, 1, [NO_VPN], None) for cmd in VPN_COMMANDS]
    + [
        (R4, "no import vrf BLUE", 0, [], ["-import vrf BLUE"]),
        (R4, "export vpn", 0, [], ["export vpn"]),
        (R4, "import vrf BLUE", 1, [NO_VRF], None),
        (R4, "no import vrf BLUE", 1, [NO_VRF], None),
        (R4, "import vrf route-map RM1", 1, [NO_VRF], None),
        (R4, "no import vrf route-map", 1, [NO_VRF], None),
        (R4, "no export vpn", 0, [], ["-export vpn"]),
    ]
)

RD = [
    (R4, "rd vpn export 65001:1", 0, [], ["rd vpn export 65001:1"]),
    (R4, "rd vpn export 65001:1", 0, [], None),
    (R4, "rd vpn export 65001:2", 0, [], ["rd vpn export 65001:2"]),
    (R4, "no rd vpn export", 0, ["Internal CLI error [rd_str]"], None),
    (R4, "no rd vpn export 65001:9", 0, [], ["-rd vpn export 65001:2"]),
    (R4, "no rd vpn export 65001:9", 0, [], None),
]

LABEL = [
    (R4, "label vpn export 100", 0, [], ["label vpn export 100"]),
    (R4, "label vpn export 100", 0, [], None),
    (R4, "no label vpn export 200", 1, [], None),
    (R4, "no label vpn export auto", 1, [], None),
    (R4, "no label vpn export 0", 0, [], ["-label vpn export 100"]),
    (R4, "label vpn export auto", 0, [], ["label vpn export auto"]),
    (R4, "label vpn export auto", 0, [], None),
    (R4, "no label vpn export 200", 1, [], None),
    (R4, "label vpn export 300", 0, [], ["label vpn export 300"]),
    (R4, "no label vpn export 300", 0, [], ["-label vpn export 300"]),
    (R4, "label vpn export auto", 0, [], ["label vpn export auto"]),
    (R4, "no label vpn export", 0, [], ["-label vpn export auto"]),
]

MODE = "label vpn export allocation-mode per-nexthop"
LABEL_MODE = [
    (R4, "no " + MODE, 1, [UNKNOWN + "no " + MODE], None),
    (R4, "label vpn export allocation-mode per-vrf", 0, [], None),
    (R4, MODE, 0, [], [MODE]),
    (R4, MODE, 0, [], None),
    (
        R4,
        "no label vpn export allocation-mode per-vrf",
        1,
        [UNKNOWN + "no label vpn export allocation-mode per-vrf"],
        None,
    ),
    (R4, "no " + MODE, 0, [], ["-" + MODE]),
    (R4, MODE, 0, [], [MODE]),
    (R4, "label vpn export allocation-mode per-vrf", 0, [], ["-" + MODE]),
]

SID_VPN = [
    (R4, "no sid vpn export auto", 0, [], None),
    (R4, "sid vpn export 5", 0, [], ["sid vpn export 5"]),
    (R4, "sid vpn export 6", 0, [], None),
    (R4, "sid vpn export auto", 1, [IDX], None),
    (R4, "sid vpn export explicit 2001:db8::5", 1, [IDX], None),
    (RED, "sid vpn per-vrf export auto", 1, PER_AF, None),
    (R4, "no sid vpn export 9", 0, [], ["-sid vpn export 5"]),
    (R4, "sid vpn export auto", 0, [], ["sid vpn export auto"]),
    (R4, "sid vpn export auto", 0, [], None),
    (R4, "sid vpn export 5", 1, [AUTO], None),
    (R4, "sid vpn export explicit 2001:db8::5", 1, [AUTO], None),
    (R4, "no sid vpn export auto", 0, [], ["-sid vpn export auto"]),
    (
        R4,
        "sid vpn export explicit 2001:db8::5",
        0,
        [],
        ["sid vpn export explicit 2001:db8::5"],
    ),
    (R4, "sid vpn export explicit 2001:db8::6", 0, [], None),
    (R4, "sid vpn export 5", 1, [EXPLICIT], None),
    (R4, "sid vpn export auto", 1, [EXPLICIT], None),
    (
        R4,
        "no sid vpn export auto",
        0,
        [],
        ["-sid vpn export explicit 2001:db8::5"],
    ),
]

SID_PER_VRF = [
    (RED, "no sid vpn per-vrf export", 0, [], None),
    (RED, "sid vpn per-vrf export 7", 0, [], ["sid vpn per-vrf export 7"]),
    (RED, "sid vpn per-vrf export 8", 0, [], None),
    (R4, "sid vpn export auto", 1, PER_VRF, None),
    (RED, "sid vpn per-vrf export auto", 1, [IDX], None),
    (RED, "sid vpn per-vrf export explicit 2001:db8::7", 1, [IDX], None),
    (RED, "no sid vpn per-vrf export", 0, [], ["-sid vpn per-vrf export 7"]),
    (RED, "sid vpn per-vrf export auto", 0, [], ["sid vpn per-vrf export auto"]),
    (RED, "sid vpn per-vrf export 7", 1, [AUTO], None),
    (RED, "sid vpn per-vrf export explicit 2001:db8::7", 1, [AUTO], None),
    (RED, "no sid vpn per-vrf export 7", 0, [], ["-sid vpn per-vrf export auto"]),
    (
        RED,
        "sid vpn per-vrf export explicit 2001:db8::7",
        0,
        [],
        ["sid vpn per-vrf export explicit 2001:db8::7"],
    ),
    (RED, "sid vpn per-vrf export 7", 1, [EXPLICIT], None),
    (RED, "sid vpn per-vrf export auto", 1, [EXPLICIT], None),
    (
        RED,
        "no sid vpn per-vrf export",
        0,
        [],
        ["-sid vpn per-vrf export explicit 2001:db8::7"],
    ),
]

DT46 = "%% DT46 %s mismatch with IPv4 unicast%s. Both address families must use the same %s."
EXPLICIT_DT46 = "sid export explicit 2001:db8::5 behavior dt46"
SID_UNICAST = [
    (
        R4,
        "sid export auto",
        1,
        ["SRv6 unicast is only supported on the default BGP instance"],
        None,
    ),
    (D4, "sid vpn export auto", 0, [], ["sid vpn export auto"]),
    (
        D4,
        "sid export auto",
        1,
        [
            "sid vpn per afi is configured.",
            "Remove it first before configuring encapsulation SRv6 over default vrf",
        ],
        None,
    ),
    (D4, "no sid vpn export auto", 0, [], ["-sid vpn export auto"]),
    (DEF, "sid vpn per-vrf export auto", 0, [], ["sid vpn per-vrf export auto"]),
    (
        D4,
        "sid export auto",
        1,
        [
            "sid vpn per-vrf is configured.",
            "Remove it first before configuring encapsulation SRv6 over default vrf.",
        ],
        None,
    ),
    (DEF, "no sid vpn per-vrf export", 0, [], ["-sid vpn per-vrf export auto"]),
    (D4, "no sid export auto", 0, [], None),
    (D4, "sid export auto route-map RM1", 0, [], ["sid export auto route-map RM1"]),
    (D4, "sid export auto route-map RM1", 0, [], None),
    (D4, "sid export auto", 0, [], None),
    (
        D4,
        "sid export auto behavior dt46",
        1,
        [
            "% SID export is already configured. Unconfigure it first to "
            "reconfigure with a different behavior."
        ],
        None,
    ),
    (
        D4,
        "sid export auto route-map RM2",
        0,
        [],
        ["sid export auto route-map RM2", "-sid export auto route-map RM1"],
    ),
    (D4, "sid export 5", 1, [AUTO], None),
    (D4, "sid export explicit 2001:db8::5", 1, [AUTO], None),
    (D4, "sid vpn export auto", 1, UNICAST, None),
    (DEF, "sid vpn per-vrf export auto", 1, UNICAST, None),
    (D4, "no sid export 9", 0, [], ["-sid export auto route-map RM2"]),
    (D4, "sid export 5", 0, [], ["sid export 5"]),
    (D4, "sid export 6", 0, [], None),
    (D4, "sid export auto", 1, [IDX], None),
    (D4, "sid export explicit 2001:db8::5", 1, [IDX], None),
    (D4, "no sid export 5", 0, [], ["-sid export 5"]),
    (
        D4,
        "sid export explicit 2001:db8::5",
        0,
        [],
        ["sid export explicit 2001:db8::5"],
    ),
    (D4, "sid export auto", 1, [EXPLICIT], None),
    (D4, "sid export 5", 1, [EXPLICIT], None),
    (D4, "no sid export auto", 0, [], ["-sid export explicit 2001:db8::5"]),
    (D4, "sid export 5 behavior dt46", 0, [], ["sid export 5 behavior dt46"]),
    (
        D6,
        "sid export auto behavior dt46",
        1,
        [DT46 % ("sid export mode", "", "mode (auto/index/explicit)")],
        None,
    ),
    (
        D6,
        "sid export 6 behavior dt46",
        1,
        [DT46 % ("sid index", " (configured as 5)", "index")],
        None,
    ),
    (D6, "sid export 5 behavior dt46", 0, [], ["address-family ipv6 unicast"]),
    (D6, "no sid export 5", 0, [], ["-address-family ipv6 unicast"]),
    (D4, "no sid export 5", 0, [], ["-sid export 5 behavior dt46"]),
    (D4, "sid export explicit 2001:db8::5 behavior dt46", 0, [], [EXPLICIT_DT46]),
    (
        D6,
        "sid export explicit 2001:db8::6 behavior dt46",
        1,
        [DT46 % ("explicit SID value", "", "SID value")],
        None,
    ),
    (D4, "no sid export auto", 0, [], ["-" + EXPLICIT_DT46]),
]

NEXTHOP = [
    (R4, "nexthop vpn export", 1, ["% Nexthop required"], None),
    (R4, "nexthop vpn export 10.0.0.9", 0, [], ["nexthop vpn export 10.0.0.9"]),
    (R4, "nexthop vpn export 10.0.0.9", 0, [], None),
    (
        R4,
        "nexthop vpn export 2001:db8::9",
        0,
        [],
        ["nexthop vpn export 2001:db8::9", "-nexthop vpn export 10.0.0.9"],
    ),
    (R4, "no nexthop vpn export", 0, [], ["-nexthop vpn export 2001:db8::9"]),
    (R4, "no nexthop vpn export 10.0.0.9", 0, [], None),
]

RT = [
    (R4, "rt vpn both", 1, ["% Command incomplete: rt vpn both"], None),
    (R4, "rt vpn import 65001:1 foo", 1, [MALFORMED], None),
    (R4, "rt vpn both 65001:1 65001:2", 0, [], ["rt vpn both 65001:1 65001:2"]),
    (R4, "no rt vpn export", 0, ["Internal CLI error [rtlist]"], None),
    (
        R4,
        "route-target vpn export 65001:3",
        0,
        [],
        ["rt vpn import 65001:1 65001:2", "rt vpn export 65001:3"],
    ),
    (
        R4,
        "no rt vpn import 65001:9",
        0,
        [],
        ["-rt vpn import 65001:1 65001:2", "rt vpn export 65001:3"],
    ),
    (R4, "no rt vpn both 65001:9", 0, [], ["-rt vpn export 65001:3"]),
]

RMAP = [
    (R4, "route-map vpn import NOPE", 0, [NOPE], ["route-map vpn import NOPE"]),
    (R4, "route-map vpn export RM1", 0, [], ["route-map vpn export RM1"]),
    (
        R4,
        "route-map vpn import RM2",
        0,
        [],
        ["route-map vpn import RM2", "-route-map vpn import NOPE"],
    ),
    (R4, "no route-map vpn import", 0, ["Internal CLI error [rmap_str]"], None),
    (R4, "no route-map vpn import NOPE", 0, [], ["-route-map vpn import RM2"]),
    (R4, "no route-map vpn export RM1", 0, [], ["-route-map vpn export RM1"]),
]

IMPORT_VRF = [
    (R4, "import vrf route-map", 0, ["% Must include route-map name"], None),
    (R4, "import vrf RED", 0, ["% Cannot import vrf RED into itself"], None),
    (R4, "no import vrf RED", 0, ["% Cannot unimport vrf RED into itself"], None),
    (
        D4,
        "import vrf default",
        0,
        ["% Cannot import vrf default into itself"],
        None,
    ),
    (R4, "import vrf BLUE", 0, [], ["import vrf BLUE"]),
    (R4, "import vrf BLUE", 0, [], None),
    (R4, "import vrf GONE", 0, [], ["import vrf GONE"]),
    (R4, "no import vrf GONE", 0, [], ["-import vrf GONE"]),
    (R4, "import vrf route-map NOPE", 0, [NOPE], ["import vrf route-map NOPE"]),
    (
        R4,
        "import vrf route-map RM1",
        0,
        [],
        ["import vrf route-map RM1", "-import vrf route-map NOPE"],
    ),
    (R4, "no import vrf BLUE", 0, [], ["-import vrf BLUE", "import vrf route-map RM1"]),
    # the route-map alone keeps the address family on the import vrf side
    (R4, "rd vpn export 65001:1", 1, [NO_VPN], None),
    (R4, "no import vrf route-map", 0, [], ["-import vrf route-map RM1"]),
    (R4, "rd vpn export 65001:1", 0, [], ["rd vpn export 65001:1"]),
    (R4, "no rd vpn export 65001:1", 0, [], ["-rd vpn export 65001:1"]),
]

REDIRECT = [
    (R4, "rt6 redirect import 2001:db8::1:1", 1, [], None),
    (R4, "no rt6 redirect import 2001:db8::1:1", 1, [], None),
    (R4, "rt redirect import foo", 1, [MALFORMED], None),
    (R4, "rt redirect import 65001:5", 0, [], ["rt redirect import 65001:5"]),
    (
        R4,
        "route-target redirect import 65001:6 65001:7",
        0,
        [],
        ["rt redirect import 65001:6 65001:7", "-rt redirect import 65001:5"],
    ),
    (
        R4,
        "no rt redirect import 65001:9",
        0,
        [],
        ["-rt redirect import 65001:6 65001:7"],
    ),
    (
        R6,
        "rt6 redirect import 2001:db8::1:1",
        0,
        [],
        ["rt6 redirect import 2001:db8::1:1"],
    ),
    (
        R6,
        "no route-target6 redirect import 2001:db8::1:1",
        0,
        [],
        ["-rt6 redirect import 2001:db8::1:1"],
    ),
]

SRV6 = [
    (SR, "no locator loc1", 0, [], None),
    (SR, "locator loc1", 0, [], ["locator loc1"]),
    (SR, "locator loc1", 0, [], None),
    (SR, "locator loc2", 1, ["srv6 locator is already configured"], None),
    (SR, "no locator loc2", 1, ["% No srv6 locator is configured"], None),
    (SR, "no locator loc1", 0, [], ["-locator loc1"]),
    (SR, "locator loc2", 0, [], ["locator loc2"]),
    (
        SR,
        "encap-behavior H_Encaps_Red",
        0,
        [],
        ["locator loc2", "encap-behavior H_Encaps_Red"],
    ),
    (
        DEF,
        "no segment-routing srv6",
        0,
        [],
        ["-locator loc2", "-encap-behavior H_Encaps_Red", "-segment-routing srv6"],
    ),
    (DEF, "no segment-routing srv6", 0, [], None),
]

RMAP_SET = [
    (RM, "set ipv4 vpn next-hop 2001:db8::1", 1, ["% IPv4 next-hop expected"], None),
    (RM, "set ipv6 vpn next-hop 10.0.0.1", 1, ["% IPv6 next-hop expected"], None),
    (
        RM,
        "set ipv4 vpn next-hop 10.0.0.1",
        0,
        [],
        ["set ipv4 vpn next-hop 10.0.0.1"],
    ),
    (
        RM,
        "set ipv6 vpn next-hop 2001:db8::1",
        0,
        [],
        ["set ipv6 vpn next-hop 2001:db8::1"],
    ),
    (RM, "no set ipv4 vpn next-hop", 0, [], ["-set ipv4 vpn next-hop 10.0.0.1"]),
    (RM, "no set ipv6 vpn next-hop", 0, [], ["-set ipv6 vpn next-hop 2001:db8::1"]),
]

NET4 = "network 10.1.1.0/24 rd 65001:1 label 100"
NET4R = "network 10.1.2.0/24 rd 65001:1 label 100 route-map RM1"
NET6 = "network 2001:db8:1::/64 rd 65001:1 label 100"
LINKLOCAL = "% Malformed prefix (link-local address)"
NO_RD = "% Can't find static route RD specified 65001:9"
NO_ROUTE = "% Can't find static route specified"
NETWORK = [
    (V4, "no " + NET4, 1, ["% Can't find static route RD specified 65001:1"], None),
    (V4, NET4, 0, [], [NET4]),
    (V4, NET4, 0, [], None),
    (V4, NET4R, 0, [], [NET4R]),
    (V4, "no network 10.1.1.0/24 rd 65001:9 label 100", 1, [NO_RD], None),
    (V4, "no network 10.9.9.0/24 rd 65001:1 label 100", 1, [NO_ROUTE], None),
    (V4, "no network 10.1.2.0/24 rd 65001:1 label 100", 0, [], ["-" + NET4R, NET4]),
    (V6, "network fe80::/64 rd 65001:1 label 100", 1, [LINKLOCAL], None),
    (V6, "no network fe80::/64 rd 65001:1 label 100", 1, [LINKLOCAL], None),
    (V6, NET6 + " route-map RM1", 0, [], [NET6 + " route-map RM1"]),
    (V6, NET6, 0, [], [NET6, "-" + NET6 + " route-map RM1"]),
    (V6, "no network 2001:db8:9::/64 rd 65001:1 label 100", 1, [NO_ROUTE], None),
    (V6, "no " + NET6, 0, [], ["-" + NET6]),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def running(r1):
    "The lines of the running configuration, without their indentation."
    out = r1.vtysh_cmd("show running-config")
    assert "router bgp 65001" in out, out
    return [line.strip() for line in out.splitlines()]


def mismatches(r1, steps):
    "Run the steps of a table, return what differs from the table."
    bad = []
    for context, cmd, status, answer, lines in steps:
        before = running(r1)
        try:
            config_answer(r1, "configure terminal\n" + context + cmd, status, answer)
        except AssertionError as error:
            bad.append("%s: %s" % (cmd, str(error).split("\n", maxsplit=1)[0]))
        after = running(r1)
        if lines is None:
            if after != before:
                diff = set(after) ^ set(before)
                bad.append("%s: changed the running configuration: %s" % (cmd, diff))
            continue
        for line in lines:
            absent = line.startswith("-")
            if (line.lstrip("-") in after) == absent:
                bad.append(
                    "%s: %r %s"
                    % (cmd, line.lstrip("-"), "left" if absent else "missing")
                )
    return bad


def check(tgen, steps):
    "The steps of a table answer and change what the table says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = mismatches(tgen.gears["r1"], steps)
    assert not bad, "\n".join(bad)


def test_vpn_and_import_vrf_commands_exclude_each_other(tgen):
    check(tgen, EXCLUSION)


def test_rd_vpn_export(tgen):
    check(tgen, RD)


def test_label_vpn_export(tgen):
    check(tgen, LABEL)


def test_label_vpn_export_allocation_mode(tgen):
    check(tgen, LABEL_MODE)


def test_sid_vpn_export(tgen):
    check(tgen, SID_VPN)


def test_sid_vpn_per_vrf_export(tgen):
    check(tgen, SID_PER_VRF)


def test_sid_export(tgen):
    check(tgen, SID_UNICAST)


def test_nexthop_vpn_export(tgen):
    check(tgen, NEXTHOP)


def test_rt_vpn(tgen):
    check(tgen, RT)


def test_route_map_vpn(tgen):
    check(tgen, RMAP)


def test_import_vrf(tgen):
    check(tgen, IMPORT_VRF)


def test_rt_redirect_import(tgen):
    check(tgen, REDIRECT)


def test_srv6_locator(tgen):
    check(tgen, SRV6)


def test_set_vpn_next_hop(tgen):
    check(tgen, RMAP_SET)


def test_network_rd(tgen):
    check(tgen, NETWORK)


def vpn_prefixes(r1):
    "The prefixes per RD in the IPv4 VPN table, without the RDs that have none."
    out = json.loads(r1.vtysh_cmd("show bgp ipv4 vpn json"))
    rds = out.get("routes", {}).get("routeDistinguishers", {})
    return {rd: sorted(prefixes) for rd, prefixes in rds.items() if prefixes}


def test_network_rd_originates_the_route(tgen):
    "An accepted network with an RD is in the VPN table, a removed one is not."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    check(tgen, [(V4, NET4, 0, [], [NET4])])
    want = {"65001:1": ["10.1.1.0/24"]}
    _, got = topotest.run_and_expect(
        functools.partial(vpn_prefixes, r1), want, count=30, wait=1
    )
    assert got == want, got
    check(tgen, [(V4, "no " + NET4, 0, [], ["-" + NET4])])
    _, got = topotest.run_and_expect(
        functools.partial(vpn_prefixes, r1), {}, count=30, wait=1
    )
    assert got == {}, got
