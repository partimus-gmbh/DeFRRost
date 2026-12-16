#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
frr-router in mgmtd: what mgmtd takes and refuses, whether zebra applies
it or not.

- A tree that sets every kind of node is committed through the MD-CLI,
  compare shows it before the commit and running holds it after.
- Refusals of the schema come back from a commit of the MD-CLI with their
  text, and running stays as it was.
- One model at a time: a classic command that writes frr-zebra's
  container zebra beside frr-router is refused, and frr-router beside such
  a command is refused, each naming what both models hold. Once the
  classic setting is gone, the same commit is taken.
"""

import os

import pytest
from lib.md_cli import md_ok
from lib.mgmt_edit import config, datastore, refused, vtysh_lines
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROUTER = "/configure router"
TOP = "/frr-router:router"
ZEBRA = "/frr-zebra:zebra"
VRF_TABLE_RANGE = "/frr-vrf:lib/vrf[name='default']/frr-zebra:zebra/table-range"

TREE = [
    ROUTER + " forwarding ipv4 true",
    ROUTER + " forwarding ipv6 false",
    ROUTER + " rib work-queue-hold-time 20",
    ROUTER + " rib allow-external-route-update true",
    ROUTER + ' rib kernel-table-import ipv4-unicast 10 route-map "RM"',
    ROUTER + " nexthop-group keep-time 30",
    ROUTER + " nexthop-group resilience buckets 64",
    ROUTER + " nexthop-group resilience idle-timer 120",
    ROUTER + " nexthop-group resilience unbalanced-timer 300",
    ROUTER + " kernel netlink-batch size 4096",
    ROUTER + " kernel netlink-batch send-threshold 2048",
    ROUTER + " table-manager range start 5000",
    ROUTER + " table-manager range end 6000",
    ROUTER + " mpls dynamic-label-block start 50000",
    ROUTER + " mpls dynamic-label-block end 60000",
    ROUTER + " mpls static-lsp 100 next-hop 10.0.0.2 out-label implicit-null",
    ROUTER + " mpls fec-binding 10.1.0.0/24 label 400",
    ROUTER + ' mpls pseudowire "pw0" neighbor 10.0.0.9',
    ROUTER + ' mpls pseudowire "pw0" local-label 300',
    ROUTER + ' mpls pseudowire "pw0" remote-label 301',
]

TREE_JSON = {
    "frr-router:router": {
        "forwarding": {"ipv4": True, "ipv6": False},
        "rib": {
            "work-queue-hold-time": 20,
            "allow-external-route-update": True,
            "kernel-table-import": [
                {"afi-safi": "ipv4-unicast", "table-id": 10, "route-map": "RM"}
            ],
        },
        "nexthop-group": {
            "keep-time": 30,
            "resilience": {
                "buckets": 64,
                "idle-timer": 120,
                "unbalanced-timer": 300,
            },
        },
        "kernel": {"netlink-batch": {"size": 4096, "send-threshold": 2048}},
        "table-manager": {"range": {"start": 5000, "end": 6000}},
        "mpls": {
            "dynamic-label-block": {"start": 50000, "end": 60000},
            "static-lsp": [
                {
                    "in-label": 100,
                    "next-hop": [{"address": "10.0.0.2", "out-label": "implicit-null"}],
                }
            ],
            "fec-binding": [{"prefix": "10.1.0.0/24", "label": 400}],
            "pseudowire": [
                {
                    "interface": "pw0",
                    "neighbor": "10.0.0.9",
                    "local-label": 300,
                    "remote-label": 301,
                }
            ],
        },
    }
}

REFUSALS = [
    (
        "label block end below start",
        [
            ROUTER + " mpls global-label-block start 20000",
            ROUTER + " mpls global-label-block end 19000",
        ],
        "The end of the label block is below its start.",
    ),
    (
        "pseudowire with one label",
        [ROUTER + ' mpls pseudowire "pw1" local-label 500'],
        "local-label needs remote-label.",
    ),
    (
        "table range over the reserved tables",
        [
            ROUTER + " table-manager range start 200",
            ROUTER + " table-manager range end 300",
        ],
        "The range holds one of the reserved tables 252 to 255.",
    ),
    (
        "table import of a missing route-map",
        [ROUTER + ' rib kernel-table-import ipv6-unicast 11 route-map "NOPE"'],
        "NOPE",
    ),
]

BOTH = "frr-router and frr-zebra both hold router wide settings of zebra"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"]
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


def router_config(node, name="running"):
    "frr-router's configuration of a datastore."
    return datastore(node, name, TOP)


def zebra_settings(node):
    "frr-zebra's settings in running: its container and the table range."
    return datastore(node, "running", ZEBRA), datastore(
        node, "running", VRF_TABLE_RANGE
    )


def configure(node, lines):
    "Commit lines in an exclusive MD-CLI session of their own."
    return md_ok(
        node, ["edit-config exclusive"] + lines + ["commit", "exit all", "quit-config"]
    )


def clear(node):
    "No frr-router configuration."
    if router_config(node):
        configure(node, ["delete " + ROUTER])
    assert router_config(node) == {}


def with_tree(node):
    "TREE committed alone."
    clear(node)
    configure(node, TREE)
    assert router_config(node) == TREE_JSON


def md_refused(node, what, lines, message):
    """lines committed in an exclusive MD-CLI session must be refused with
    message, and leave running as it was."""
    before = router_config(node)
    status, out = vtysh_lines(
        node, ["/!md-cli", "edit-config exclusive"] + lines + ["commit", "quit-config"]
    )
    refused(node, what, status, out, message)
    assert router_config(node) == before
    return out


def legacy_refused(node, what, lines, message):
    """lines of the classic CLI, from configure terminal on, must be refused
    with message."""
    status, out = vtysh_lines(node, ["configure terminal"] + lines)
    refused(node, what, status, out, message)
    return out


#
# tests
#


def test_tree_compare_commit(tgen):
    """The tree: compare shows it before the commit, running holds it after.
    frr-zebra holds nothing of it."""
    r1 = tgen.gears["r1"]
    assert zebra_settings(r1) == ({}, {})
    clear(r1)
    out = md_ok(
        r1,
        ["edit-config exclusive"]
        + TREE
        + ["exit all", "compare", "commit", "quit-config"],
    )
    added = [line[1:].strip() for line in out.splitlines() if line.startswith("+")]
    for line in ("router {", "work-queue-hold-time 20", 'pseudowire "pw0" {'):
        assert line in added, (line, out)
    assert router_config(r1) == TREE_JSON
    assert zebra_settings(r1) == ({}, {})


@pytest.mark.parametrize(
    "lines,message", [case[1:] for case in REFUSALS], ids=[case[0] for case in REFUSALS]
)
def test_refusal(tgen, lines, message):
    "A commit on top of the tree is refused with its text, running stays."
    r1 = tgen.gears["r1"]
    if router_config(r1) != TREE_JSON:
        with_tree(r1)
    md_refused(r1, lines[0], lines, message)


# classic commands that write frr-zebra, and the node each writes
CLASSIC = [
    (["ip forwarding"], ZEBRA + "/ip-forwarding"),
    (["ipv6 forwarding"], ZEBRA + "/ipv6-forwarding"),
    (["zebra work-queue 20"], ZEBRA + "/workqueue-hold-timer"),
    (["zebra nexthop-group keep 30"], ZEBRA + "/nexthop-group/keep-time"),
    (["mpls label global-block 16000 17000"], ZEBRA + "/mpls/global-label-block"),
    (["mpls lsp 200 10.0.0.3 300"], ZEBRA + "/mpls/static-lsp"),
    (["pseudowire pw1"], ZEBRA + "/mpls/pseudowire"),
    (["ip import-table 12"], ZEBRA + "/import-kernel-table"),
    (["fpm address 127.0.0.1"], ZEBRA + "/frr-zebra-fpm:fpm/server"),
    (["ip table range 1000 2000"], "/frr-zebra:zebra/table-range"),
]


@pytest.mark.parametrize("lines,held", CLASSIC, ids=[case[0][0] for case in CLASSIC])
def test_classic_beside_frr_router_refused(tgen, lines, held):
    """A classic command that writes frr-zebra beside frr-router's tree is
    refused, naming a node of each model. frr-zebra stays empty."""
    r1 = tgen.gears["r1"]
    if router_config(r1) != TREE_JSON:
        with_tree(r1)
    out = legacy_refused(r1, lines[-1], lines, BOTH)
    assert held in out, (held, out)
    assert "/frr-router:router/" in out, out
    assert zebra_settings(r1) == ({}, {})
    assert router_config(r1) == TREE_JSON


def test_frr_router_beside_classic_refused(tgen):
    """frr-router beside a classic setting of frr-zebra is refused through
    the MD-CLI, naming both. Once the classic setting is gone, the same
    commit is taken."""
    r1 = tgen.gears["r1"]
    clear(r1)
    for classic, held, undo in (
        (
            "zebra work-queue 20",
            ZEBRA + "/workqueue-hold-timer",
            "no zebra work-queue",
        ),
        (
            "ip table range 1000 2000",
            "/frr-zebra:zebra/table-range",
            "no ip table range",
        ),
        (
            "mpls label global-block 16000 17000",
            ZEBRA + "/mpls/global-label-block",
            "no mpls label global-block",
        ),
    ):
        config(r1, "configure terminal\n%s\n" % classic)
        out = md_refused(r1, "forwarding", [ROUTER + " forwarding ipv4 true"], BOTH)
        assert held in out, (held, out)
        assert "/frr-router:router/forwarding/ipv4" in out, out
        config(r1, "configure terminal\n%s\n" % undo)
        assert zebra_settings(r1) == ({}, {})
    configure(r1, [ROUTER + " forwarding ipv4 true"])
    assert router_config(r1) == {"frr-router:router": {"forwarding": {"ipv4": True}}}
    clear(r1)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
