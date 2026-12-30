#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Policies, prefix lists and access lists in the MD-CLI.

/policy has every sort of node: lists with a key and with two, entries that
the user orders, leaf-lists, leaves without a value, choices and containers
that are there or not. Each is typed as a line of its own, and shown so that
what is shown can be typed again.

Several modules have a top-level container lib. A name that several modules
carry in one place is typed and shown as module:name, a bare name there is
refused with the choices. A name only one module carries there is typed and
shown bare.
"""

import json
import os

import pytest
from lib.md_cli import body, md_ok, terminal
from lib.policy_statements import (
    ACCESS,
    POLICY,
    access_list,
    access_lists,
    found,
    names,
    policy,
    prefix_list,
    running,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

TOP = "/configure policy"
FILTER = "/configure " + ACCESS
RM = TOP + ' policy-statement "RM"'
ENTRY = RM + ' entry "ten"'

# One node of each sort below an entry of RM.
NODES = [
    # a reference, a leaf-list whole and with one value more
    "from prefix-list PL",
    "from family [ipv4-unicast ipv6-unicast]",
    "from family l2vpn-evpn",
    # a leaf without a value, a container with two leaves
    "from received-from this-router",
    "from community list CL",
    "from community match any-member",
    "action type next-entry",
    # the second case of a choice in the place of the first
    "action metric set 5",
    "action metric add 7",
    "action next-hop self",
    # a list with two keys, and one inside of a container that is there or not
    "action community add community 65001 5",
    "action community add well-known no-export",
    "action as-path prepend as-number 65001",
    "action as-path prepend repeat 3",
]
MADE = {
    "name": "ten",
    "from": {
        "prefix-list": "PL",
        "family": ["ipv4-unicast", "ipv6-unicast", "l2vpn-evpn"],
        "received-from": {"this-router": [None]},
        "community": {"list": "CL", "match": "any-member"},
    },
    "action": {
        "type": "next-entry",
        "metric": {"add": 7},
        "next-hop": {"self": [None]},
        "community": {
            "add": {
                "community": [{"global-admin": 65001, "local-admin": 5}],
                "well-known": ["no-export"],
            }
        },
        "as-path": {"prepend": {"as-number": 65001, "repeat": 3}},
    },
}

LISTS = [
    TOP + " prefix-list PL prefix 10.0.0.0/8 orlonger",
    TOP + " prefix-list PL prefix 10.0.0.0/8 through max-length 16",
    TOP + " community-list CL community 65001 1",
    FILTER + " access-list ipv4 AL entry 10 action deny",
    FILTER + " access-list ipv4 AL entry 10 ipv4-prefix 10.1.0.0/16",
]
LINES = (
    LISTS
    + [ENTRY + " " + words for words in NODES]
    + [RM + " entry last action type reject"]
)


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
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


#
# helpers
#


def held(node):
    "The policies and access lists of running, {} for none."
    data = {POLICY: running(node), ACCESS: running(node, ACCESS)}
    return {root: tree for root, tree in data.items() if tree}


def configure(node, lines):
    "Commit lines in an exclusive session of their own."
    # a line that ends at an entry of a list goes on from there
    return md_ok(
        node,
        ["edit-config exclusive"] + lines + ["commit", "exit all", "quit-config"],
    )


def clear(node):
    "Remove every policy and list."
    lines = ["delete /configure " + root for root in held(node)]
    if lines:
        configure(node, lines)
    assert held(node) == {}


def session(node, lines):
    """Lines on a terminal in an exclusive session that is left without a
    commit: the output of each line. A refused line does not end it."""
    steps = [{"send": "/!md-cli"}, {"send": "edit-config exclusive"}]
    steps += [{"send": line} for line in lines]
    steps += [{"send": "discard"}, {"send": "exit all"}, {"send": "quit-config"}]
    return terminal(node, steps)[2 : 2 + len(lines)]


def refusal(out):
    "The line of out that starts with %, None without one."
    for line in out.splitlines():
        if line.startswith("%"):
            return line
    return None


#
# tests
#


def test_every_sort_of_node(tgen):
    "Each line makes its node in running, and the entries stand as typed."
    r1 = tgen.gears["r1"]
    clear(r1)
    configure(r1, LINES)
    tree = running(r1)
    assert found(tree, "policy-statement", "RM", "ten") == MADE
    assert found(tree, "policy-statement", "RM")["entry"][1] == {
        "name": "last",
        "action": {"type": "reject"},
    }
    want = prefix_list("PL", ("10.0.0.0/8", "orlonger"), ("10.0.0.0/8", "through", 16))
    assert found(tree, "prefix-list", "PL") == want
    clear(r1)


def test_bare_names(tgen):
    """A bare name that several modules carry in one place is refused with
    a message that names the qualified choices. A bare name only one module
    carries there works, and the same with its module."""
    r1 = tgen.gears["r1"]
    clear(r1)
    out = session(
        r1,
        [
            "/configure lib",
            RM + " entry a action type accept",
            "/configure " + POLICY + ' policy-statement "RM" entry a action tag 5',
            "info " + RM,
        ],
    )
    line = refusal(out[0])
    assert line and "ambiguous" in line, out[0]
    for name in (ACCESS, "frr-interface:lib", "frr-vrf:lib"):
        assert name in line, (name, line)
    assert refusal(out[1]) is None, out[1]
    assert refusal(out[2]) is None, out[2]
    assert "type accept" in out[3] and "tag 5" in out[3], out[3]
    assert held(r1) == {}


def test_info_round_trip(tgen):
    """info flat prints the qualified form where a bare name would be
    ambiguous: its lines typed into an empty candidate give the same
    tree. info as a tree and compare print the same names."""
    r1 = tgen.gears["r1"]
    clear(r1)
    out = md_ok(
        r1,
        ["edit-config exclusive"]
        + LINES
        + ["compare", "compare flat", "commit", "exit all", "quit-config"],
    )
    for name in ("policy {", "frr-filter:lib {", "add 7", "this-router"):
        assert name in out, (name, out)
    original = held(r1)
    data = {}
    for place in (TOP, FILTER):
        data.update(json.loads(body(md_ok(r1, ["info json " + place]))))
    assert data == original, data

    flat = body(md_ok(r1, ["info flat /configure"])).splitlines()
    tree = body(md_ok(r1, ["info /configure"]))
    for name in ("policy {", "frr-filter:lib {", "well-known", "repeat 3"):
        assert name in tree, (name, tree)
    assert not any(line.startswith("    lib ") for line in flat), flat
    flat = [
        line.strip()
        for line in flat
        if line.startswith(("    policy ", "    frr-filter:lib "))
    ]
    assert any(line.startswith("policy ") for line in flat), flat
    assert any(line.startswith("frr-filter:lib ") for line in flat), flat

    clear(r1)
    configure(r1, ["/configure " + line for line in flat])
    assert held(r1) == original
    clear(r1)


def socket_errors(r1):
    "The socket write errors mgmtd has logged."
    return r1.net.getLog("log", "mgmtd").count("write error to fd")


def test_completion(tgen):
    """? names what can stand below a node, a tab completes a name, bare or
    behind its module, and the help of a list's first key logs no error in
    mgmtd."""
    r1 = tgen.gears["r1"]
    clear(r1)
    entry = RM + " entry a"
    errors = socket_errors(r1)
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config exclusive"},
            {"send": entry + " action type accept"},
            {"send": entry + " from ?", "end": "", "until": "vpn-dataplane"},
            {"send": "\x15" + entry + " action ?", "end": "", "until": "weight"},
            {"send": "\x15" + entry + " from as-p\t", "end": "", "until": "as-path "},
            {
                "send": "\x15" + entry + " frr-policy:acti\t",
                "end": "",
                "until": "frr-policy:action ",
            },
            {
                "send": "\x15" + TOP + " policy-statement ?",
                "end": "",
                "until": "RM",
            },
            {"send": "\x15discard"},
            {"send": "exit all"},
            {"send": "quit-config"},
        ],
    )
    conditions = [line.strip() for line in res[3].splitlines()]
    for name in ("as-path", "prefix-list", "received-from"):
        assert any(line.startswith(name + " ") for line in conditions), res[3]
    changes = [line.strip() for line in res[4].splitlines()]
    for name in ("as-path", "metric", "metric-type"):
        assert any(line.startswith(name + " ") for line in changes), res[4]
    assert "as-path " in res[5], res[5]
    assert "frr-policy:action " in res[6], res[6]
    assert "RM" in res[7], res[7]
    assert socket_errors(r1) == errors, "mgmtd logged a socket write error"
    assert held(r1) == {}


def test_lists(tgen):
    """A prefix list and an access list created, shown, compared, committed
    and deleted."""
    r1 = tgen.gears["r1"]
    clear(r1)
    out = md_ok(
        r1,
        ["edit-config exclusive"]
        + LISTS[:1]
        + LISTS[3:]
        + ["compare", "info " + TOP, "info " + FILTER, "commit", "quit-config"],
    )
    assert "+   policy {" in out, out
    assert '+       prefix-list "PL" {' in out, out
    assert "+   frr-filter:lib {" in out, out
    assert '+       access-list ipv4 "AL" {' in out, out
    assert "    ipv4-prefix 10.1.0.0/16" in out, out
    want = policy(prefix_list("PL", ("10.0.0.0/8", "orlonger")))
    want.update(access_lists(access_list("ipv4", "AL", (10, "deny", "10.1.0.0/16"))))
    assert held(r1) == want

    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            "delete " + TOP + " prefix-list PL",
            "delete " + FILTER + " access-list ipv4 AL",
            "compare",
            "commit",
            "quit-config",
        ],
    )
    assert '-       prefix-list "PL" {' in out, out
    assert '-       access-list ipv4 "AL" {' in out, out
    assert held(r1) == {}


def test_a_part_of_an_entry_deleted(tgen):
    """A policy with the lists that it asks in one commit, then one condition
    and one change deleted. The list that is asked can not go."""
    r1 = tgen.gears["r1"]
    clear(r1)
    configure(r1, LINES)
    assert names(running(r1), "policy-statement") == ["RM"]
    configure(
        r1,
        ["delete " + ENTRY + " from community", "delete " + ENTRY + " action metric"],
    )
    want = json.loads(json.dumps(MADE))
    del want["from"]["community"]
    del want["action"]["metric"]
    assert found(running(r1), "policy-statement", "RM", "ten") == want
    configure(r1, ["delete " + TOP + " community-list CL"])
    out = session(r1, ["delete " + TOP + " prefix-list PL", "validate"])
    assert "PL" in (refusal(out[1]) or ""), out[1]
    assert names(running(r1), "prefix-list") == ["PL"]
    clear(r1)


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
