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
- zebra's router wide settings and its settings of a VRF have no classic
  command and no node of frr-zebra: vtysh knows none of the commands, in
  the configuration and in a VRF, and mgmtd's schema has no
  /frr-zebra:zebra.
"""

import os

import pytest
from lib.md_cli import md_ok
from lib.mgmt_edit import (
    PARSER_REJECTION,
    datastore,
    edit_refused,
    native_edit_refused,
    refused,
    rejections,
    vtysh_lines,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROUTER = "/configure router"
TOP = "/frr-router:router"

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


def test_tree_compare_commit(tgen):
    "The tree: compare shows it before the commit, running holds it after."
    r1 = tgen.gears["r1"]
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


@pytest.mark.parametrize(
    "lines,message", [case[1:] for case in REFUSALS], ids=[case[0] for case in REFUSALS]
)
def test_refusal(tgen, lines, message):
    "A commit on top of the tree is refused with its text, running stays."
    r1 = tgen.gears["r1"]
    if router_config(r1) != TREE_JSON:
        with_tree(r1)
    md_refused(r1, lines[0], lines, message)


# the classic commands of zebra's settings, one line each
CLASSIC = [
    "ip forwarding",
    "ipv6 forwarding",
    "zebra route-map delay-timer 10",
    "allow-external-route-update",
    "zebra dplane limit 300",
    "zebra zapi-packets 100",
    "zebra work-queue 20",
    "zebra nexthop-group resilience buckets 64 idle-timer 120 unbalanced-timer 300",
    "zebra nexthop kernel enable",
    "zebra nexthop proto only",
    "zebra nexthop resolve-via-backup",
    "pbr nexthop-resolve",
    "zebra nexthop-group keep 30",
    "zebra kernel netlink batch-tx-buf 4096 2048",
    "zebra protodown reason-bit 3",
    "mpls lsp 200 10.0.0.3 300",
    "mpls label bind 10.2.0.0/24 500",
    "mpls label global-block 16000 17000",
    "mpls label dynamic-block 40000 41000",
    "pseudowire pw1",
    "ip import-table 12",
    "ipv6 import-table 12",
    "ip table range 1000 2000",
    "fpm address 127.0.0.1",
    "fpm use-next-hop-groups",
    "fpm use-route-replace",
    "ip router-id 10.0.0.1",
    "router-id 10.0.0.1",
    "ipv6 router-id 2001:db8::1",
    "ip router-id 10.0.0.1 vrf red",
    "ip protocol static route-map RM",
    "ipv6 protocol static route-map RM",
    "ip nht static route-map RM",
    "ipv6 nht static route-map RM",
    "ip nht resolve-via-default",
    "ipv6 nht resolve-via-default",
    "mpls fec nexthop-resolution",
]

# the commands of the settings of a VRF, in a vrf block
CLASSIC_VRF = [
    "ip router-id 10.0.0.1",
    "router-id 10.0.0.1",
    "ipv6 router-id 2001:db8::1",
    "ip protocol static route-map RM",
    "ipv6 protocol static route-map RM",
    "ip nht static route-map RM",
    "ipv6 nht static route-map RM",
    "ip nht resolve-via-default",
    "ipv6 nht resolve-via-default",
    "mpls fec nexthop-resolution",
]


def unknown(node, lines):
    """lines from configure terminal on: the last one is unknown to vtysh,
    and nothing reached mgmtd."""
    before = datastore(node, "running", TOP)
    status, out = vtysh_lines(node, ["configure terminal"] + lines)
    bad = rejections(out)
    assert bad and PARSER_REJECTION.match(
        bad[-1].lstrip()
    ), "%s: %s is a command, vtysh exit %s\n%s" % (node.name, lines[-1], status, out)
    assert datastore(node, "running", TOP) == before


@pytest.mark.parametrize("line", CLASSIC)
def test_classic_command_gone(tgen, line):
    "vtysh knows no classic command of zebra's settings."
    unknown(tgen.gears["r1"], [line])


@pytest.mark.parametrize("line", CLASSIC_VRF)
def test_classic_vrf_command_gone(tgen, line):
    "vtysh knows no classic command of zebra's settings of a VRF."
    unknown(tgen.gears["r1"], ["vrf red", line])


def test_fpm_port_zero_refused(tgen):
    """The FPM server's port is 1 to 65535: mgmtd's schema refuses 0, for
    a zebra with or without dplane_fpm_nl alike."""
    edit_refused(
        tgen.gears["r1"],
        "merge",
        TOP,
        {"frr-router:router": {"fpm": {"server": {"address": "127.0.0.1", "port": 0}}}},
        "Unsatisfied range",
        TOP,
    )


def test_frr_zebra_container_gone(tgen):
    """A native edit of /frr-zebra:zebra is refused: mgmtd's schema has no
    such node. The MD-CLI cannot show it, it refuses every edit of
    frr-zebra as a module the classic commands configure."""
    r1 = tgen.gears["r1"]
    native_edit_refused(
        r1,
        "merge",
        "/frr-zebra:zebra",
        {"frr-zebra:zebra": {"ip-forwarding": True}},
        'Node "zebra" not found in the "frr-zebra" module',
        [TOP],
    )


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
