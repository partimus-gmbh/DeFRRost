#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Communities, route targets and route distinguishers in the MD-CLI, one word
each (64500:100). A configuration with every kind of them is typed, shown,
taken out and typed again from what was shown: running is the same. The parts
typed one behind the other give the same bytes of JSON, which has the parts as
before. On a terminal ? shows the form of a word, and the tab key completes the
words that are there and never types a form.
"""

import os

import pytest
from lib.md_cli import body, md, md_ok, terminal
from lib.mgmt_edit import datastore, mgmtd_sound
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

POLICY = "/configure policy"
CL = POLICY + ' community-list "CL"'
LL = POLICY + ' large-community-list "LL"'
EL = POLICY + ' extended-community-list "EL"'
ENTRY = POLICY + ' policy-statement "PS" entry "one"'
DOMAIN = '/configure services domain "dc"'
VPLS = '/configure services vpls "%s" domain "dc" evpn'
VRF = '/configure vrf "T"'
NEIGHBOR = (
    '/configure vrf "default" bgp neighbor "192.0.2.9" address-family ipv4-unicast'
)
LEAKING = VRF + " bgp address-family ipv4-unicast vpn-leaking"

# what a line shows and reads, and the same value in its parts
WORDS = [
    (CL + " community 64500:100", CL + " community 64500 100"),
    (CL + " community 65535:0", CL + " community 65535 0"),
    (LL + " large-community 64500:1:2", LL + " large-community 64500 1 2"),
    (EL + " route-target 64500:100", EL + " route-target as2 64500 100"),
    (EL + " route-target 64500:70000", EL + " route-target as2 64500 70000"),
    (EL + " route-target 192.0.2.1:7", EL + " route-target ipv4 192.0.2.1 7"),
    (EL + " route-target 70000:100", EL + " route-target as4 70000 100"),
    (EL + " route-target as4 64500:100", EL + " route-target as4 64500 100"),
    (EL + " route-origin 64500:5", EL + " route-origin as2 64500 5"),
    (
        ENTRY + " action community add community 64500:200",
        ENTRY + " action community add community 64500 200",
    ),
    (
        VPLS % "A" + " route-target import *:100",
        VPLS % "A" + " route-target import any-global-admin 100",
    ),
    (
        VPLS % "A" + " route-target import as4 64500:100",
        VPLS % "A" + " route-target import as4 64500 100",
    ),
    (
        VPLS % "A" + " route-target export 64500:100",
        VPLS % "A" + " route-target export as2 64500 100",
    ),
]
# values of a container: each part is a line of its own
LEAFS = [
    (
        ENTRY + " from evpn route-distinguisher 192.0.2.1:7",
        [
            ENTRY + " from evpn route-distinguisher ipv4 administrator 192.0.2.1",
            ENTRY + " from evpn route-distinguisher ipv4 assigned-number 7",
        ],
    ),
    (
        VPLS % "A" + " rd 64500:10",
        [
            VPLS % "A" + " rd as2 administrator 64500",
            VPLS % "A" + " rd as2 assigned-number 10",
        ],
    ),
    (
        VPLS % "B" + " rd as4 64500:20",
        [
            VPLS % "B" + " rd as4 administrator 64500",
            VPLS % "B" + " rd as4 assigned-number 20",
        ],
    ),
    (
        VRF + ' l3vpn domain "dc" domain-path-id 4200000000:101',
        [
            VRF + ' l3vpn domain "dc" domain-path-id global-admin 4200000000',
            VRF + ' l3vpn domain "dc" domain-path-id local-admin 101',
        ],
    ),
]
# what the values above need around them
AROUND = [
    '/configure vrf "default" type underlay',
    '/configure vrf "default" bgp autonomous-system 64500',
    VRF + " type tenant",
    DOMAIN + " underlay-vrf default",
    DOMAIN + " transport vxlan",
    VPLS % "A" + " vni 10",
    VPLS % "B" + " vni 20",
    VRF + ' l3vpn domain "dc" evpn l3vni 5000',
    CL + " well-known no-export",
    ENTRY + " action type accept",
]
TYPED = AROUND + [word for word, _ in WORDS] + [word for word, _ in LEAFS]
IN_PARTS = (
    AROUND
    + [parts for _, parts in WORDS]
    + [line for _, lines in LEAFS for line in lines]
)
ROOTS = ("/frr-policy:policy", "/frr-services:services", "/frr-vrf:vrf")

# the nodes of BGP, in a candidate that nobody commits
BGP_WORDS = [
    NEIGHBOR + " site-of-origin 64500:1",
    NEIGHBOR + " site-of-origin as4 64500:1",
    LEAKING + " export-route-distinguisher 192.0.2.1:9",
    LEAKING + " export-route-target 64500:9",
    LEAKING + " import-route-target 70000:9",
]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "staticd", ("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def running(node):
    return {root: datastore(node, "running", root) for root in ROOTS}


def commit(node, lines):
    "Lines committed in an exclusive session: what they and the reads print."
    # a line that ends at an entry of a list goes on from there
    return body(
        md_ok(
            node,
            ["edit-config exclusive"] + lines + ["commit", "exit all", "quit-config"],
        )
    )


def shown(node):
    "The lines that info prints of running, as they are typed at the root."
    out = body(md_ok(node, ["info full-context /configure"]))
    return [line.strip() for line in out.splitlines()]


def clear(node):
    "Take out all that the lines of this file configure."
    lines = shown(node)
    gone = [
        "delete /configure " + root
        for root in ("policy", "services", 'vrf "T"', 'vrf "default"')
        if any(line.startswith("/configure " + root) for line in lines)
    ]
    if gone:
        commit(node, gone)


def test_show_and_paste(tgen):
    "What info prints is typed again after all of it is gone."
    r1 = tgen.gears["r1"]
    clear(r1)
    before = running(r1)
    commit(r1, TYPED)
    lines, made = shown(r1), running(r1)
    assert made != before
    for word, _ in WORDS + LEAFS:
        assert word in lines, "%s\n%s" % (word, "\n".join(lines))

    clear(r1)
    assert running(r1) == before
    commit(r1, lines)
    assert running(r1) == made
    assert shown(r1) == lines
    mgmtd_sound(r1)


def test_words_and_parts_store_the_same(tgen):
    "JSON of the two ways to type is the same text and has the parts."
    r1 = tgen.gears["r1"]
    texts = []
    for lines in (TYPED, IN_PARTS):
        clear(r1)
        commit(r1, lines)
        texts.append(body(md_ok(r1, ["info json /configure"])))
    assert texts[0] == texts[1]
    assert "64500:100" not in texts[0]
    lists = running(r1)["/frr-policy:policy"]["frr-policy:policy"]
    assert lists["community-list"][0]["community"][0] == {
        "global-admin": 64500,
        "local-admin": 100,
    }


def test_compare_shows_the_words(tgen):
    "A changed value is the old and the new word, and compare is no commit."
    r1 = tgen.gears["r1"]
    clear(r1)
    commit(r1, TYPED)
    made = running(r1)
    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            VPLS % "A" + " rd 192.0.2.1:10",
            "delete " + CL + " community 64500:100",
            "compare full-context",
            "discard",
            "exit all",
            "quit-config",
        ],
    )
    lines = out.splitlines()
    for line in (
        "-   " + VPLS % "A" + " rd 64500:10",
        "+   " + VPLS % "A" + " rd 192.0.2.1:10",
        "-   " + CL + " community 64500:100",
    ):
        assert line in lines, out
    assert running(r1) == made


@pytest.mark.parametrize("line", BGP_WORDS)
def test_bgp(tgen, line):
    "The nodes of BGP take and show words."
    r1 = tgen.gears["r1"]
    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            line,
            "exit all",
            "info full-context /configure",
            "discard",
            "quit-config",
        ],
    )
    assert line in [each.strip() for each in out.splitlines()], out


def test_refused_with_the_forms(tgen):
    "A word that is no value: the forms are named and nothing changes."
    r1 = tgen.gears["r1"]
    clear(r1)
    before = running(r1)
    for line, want in (
        (
            CL + " community 64500:65536",
            "% 64500:65536 is no value of community, it takes <0-65535>:<0-65535>",
        ),
        (
            EL + " route-target 70000:70000",
            "% 70000:70000 is no value of route-target, it takes"
            " <0-65535>:<0-4294967295>, <ipv4-address-no-zone>:<0-65535>"
            " or <0-4294967295>:<0-65535>",
        ),
    ):
        out = md(r1, ["edit-config exclusive", line, "commit", "quit-config"])
        assert want in out.splitlines(), out
    assert running(r1) == before


def test_help_and_the_tab_key(tgen):
    "? shows the forms, the tab key types a word that is there and no form."
    r1 = tgen.gears["r1"]
    clear(r1)
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config exclusive"},
            {"send": CL + " community 64500:100"},
            {"send": "exit all"},
            {"send": CL + " community ?", "end": "", "until": "an entry of"},
            {
                "send": "\x15" + CL + " community 645\t",
                "end": "",
                "until": "community 64500:100 ",
            },
            {"send": "\x15" + EL + " route-target ?", "end": "", "until": "as4 "},
            # nothing to complete: what follows the tab is what was typed
            {
                "send": "\x15" + CL + " community 1:\t5",
                "end": "",
                "until": "community 1:5",
            },
            {"send": ""},
            {"send": "pwd"},
            {"send": "exit all"},
            {"send": "discard"},
            {"send": "quit-config"},
        ],
    )
    help_lines = [line.split() for line in res[4].splitlines()]
    assert ["<0-65535>:<0-65535>", "One"] in [w[:2] for w in help_lines], res[4]
    assert ["64500:100", "an"] in [w[:2] for w in help_lines], res[4]
    assert "community 64500:100 " in res[5], res[5]
    forms = [line.split()[0] for line in res[6].splitlines() if line.strip()]
    for word in (
        "as2",
        "as4",
        "<0-65535>:<0-4294967295>",
        "<ipv4-address-no-zone>:<0-65535>",
        "<0-4294967295>:<0-65535>",
    ):
        assert word in forms, res[6]
    assert CL + " community 1:5" in res[9], res[9]
