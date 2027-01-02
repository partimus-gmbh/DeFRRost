#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The MD-CLI: the model-driven CLI of vtysh, in the workflow of SR OS's
MD-CLI, generated from the YANG schema of the model-driven modules.

r1 runs zebra and staticd with a text configuration and a model bgpd
without BGP of its own. frr-services and the vrf list are model-driven and
configured here
through the MD-CLI only: the modes (exclusive, global, read-only, private
refused), the explicit workflow (edit-config) and the implicit one
(configure), one-line paths, leaf-lists,
compare, validate, a refused and a good commit, discard, delete, info in
every format and of each datastore, /state, /show as a context, the engine
switches in both directions, the prompt, help and completion on a
terminal.
"""

import json
import os

import pytest
from lib import topotest
from lib.md_cli import body, md, md_ok, terminal, vtysh_lines
from lib.mgmt_edit import datastore, rejections
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
VRFS = "/frr-vrf:vrf"
VRF_LIST = "frr-vrf:vrf"
MAC = "02:00:00:00:64:01"
GW = "10.0.100.1"

VRF = '/configure vrf "T10"'
BD = '/configure services vpls "bd100"'

# The frr-services object and its vrf entries as MD-CLI lines, and as data.
LINES = [
    '/configure vrf "default" type underlay',
    '/configure services domain "dc" transport vxlan',
    '/configure services domain "dc" underlay-vrf default',
    VRF + " type tenant",
    VRF + " linux-vrf t10",
    BD + " vrf T10",
    BD + ' domain "dc" evpn vni 100',
    BD + " irb unsolicited-neighbor-learning enable",
    BD + ' irb anycast "gw" mac ' + MAC,
    BD + ' irb anycast "gw" ipv4 ' + GW,
]

EXPECTED_SERVICES = {
    "domain": [{"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}],
    "vpls": [
        {
            "name": "bd100",
            "vrf": "T10",
            "domain": [{"name": "dc", "evpn": {"vni": 100}}],
            "irb": {
                "unsolicited-neighbor-learning": "enable",
                "anycast": [{"name": "gw", "mac": MAC, "ipv4": [GW]}],
            },
        }
    ],
}
EXPECTED_VRFS = [
    {"name": "default", "type": "underlay"},
    {"name": "T10", "type": "tenant", "linux-vrf": "t10"},
]
EXPECTED = (EXPECTED_SERVICES, {e["name"]: e for e in EXPECTED_VRFS})
EMPTY = ({}, {})


def dataplane(r1):
    "VRF t10, a VLAN-aware bridge with vxlan0 carrying VNI 100, SVI vlan100."
    for cmd in (
        "ip link add t10 type vrf table 10",
        "ip link set t10 up",
        "ip link add bridge type bridge stp_state 0 vlan_filtering 1",
        "ip link set bridge addrgenmode none",
        "ip link set bridge up",
        "ip link add vxlan0 type vxlan dstport 4789 local 10.10.10.10"
        " nolearning external",
        "ip link set vxlan0 master bridge addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on",
        "bridge link set dev vxlan0 learning off",
        "bridge vlan del vid 1 dev vxlan0",
        "bridge vlan add vid 100 dev vxlan0",
        "bridge vlan add vid 100 dev vxlan0 tunnel_info id 100",
        "bridge vlan add vid 100 dev bridge self",
        "ip link set vxlan0 up",
        "ip link add link bridge name vlan100 type vlan id 100",
        "ip link set vlan100 address " + MAC,
        "ip link set vlan100 master t10",
        "ip link set vlan100 up",
    ):
        r1.cmd_raises(cmd)


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    dataplane(r1)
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


def services(node, name="running"):
    "The frr-services configuration of a datastore, {} if it has none."
    return datastore(node, name, ROOT).get(MODULE, {})


def vrfs(node, name="running"):
    "The vrf entries of a datastore by name, {} if it has none."
    return {e["name"]: e for e in datastore(node, name, VRFS).get(VRF_LIST, [])}


def config(node, name="running"):
    "The frr-services configuration and the vrf entries of a datastore."
    return services(node, name), vrfs(node, name)


def configure(node, lines):
    "Commit lines in an exclusive session of their own."
    md_ok(node, ["edit-config exclusive"] + lines + ["commit", "quit-config"])


def clear(node):
    "Remove all of frr-services and every vrf entry, in one commit."
    lines = ["delete /configure services"] if services(node) else []
    lines += ['delete /configure vrf "%s"' % name for name in vrfs(node)]
    if lines:
        configure(node, lines)
    assert config(node) == EMPTY


def check_irb_resolved(node):
    out = md(node, ["info json " + BD.replace("/configure", "/state") + " irb"])
    try:
        irb = json.loads(body(out))[MODULE]["vpls"][0]["irb"]
    except (ValueError, KeyError, IndexError):
        return "no irb state: %s" % out
    if irb.get("svi-state") != "resolved" or irb.get("oper-svi") != "vlan100":
        return "irb not resolved: %s" % irb
    return None


def expect(fn, *args):
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=30, wait=1)
    assert result is None, result


#
# tests
#


def test_operational_mode(tgen):
    """A session starts in operational mode at the root: the configuration
    is read, not changed, and a mode is entered by name."""
    r1 = tgen.gears["r1"]
    out = md_ok(r1, ["pwd", "info /configure services"])
    assert body(out) == "/", out

    out = md(r1, [VRF])
    assert "% Not in a configuration mode" in out, out
    out = md(r1, ["edit-config private"])
    assert "% The private mode is not available" in out, out
    out = md(r1, ["edit-config shared"])
    assert "% Unknown mode shared" in out, out
    out = md(r1, ["configure"])
    assert "% configure exclusive|global|read-only" in out, out
    out = md(r1, ["delete " + VRF])
    assert "% Not in a configuration mode" in out, out
    assert config(r1, "candidate") == EMPTY


def test_explicit_workflow(tgen):
    """edit-config exclusive: one-line paths from anywhere, a path that ends
    at a container moves there and one that ends at a leaf does not, compare
    of the whole candidate, validate, commit, info in every format,
    quit-config at the root only."""
    r1 = tgen.gears["r1"]
    out = md(
        r1,
        ["edit-config exclusive"]
        + LINES
        + [
            "pwd",
            "exit all",
            "compare",
            "validate",
            "commit",
            "compare",
            "/configure vrf T10",
            "pwd",
            "info flat",
            "/configure services",
            "info flat",
            "info full-context",
            "quit-config",
        ],
    )
    # the refused quit-config ends the vtysh -c run
    left = md_ok(
        r1, ["edit-config exclusive", "/configure services", "exit all", "quit-config"]
    )
    assert config(r1) == EXPECTED
    assert config(r1, "candidate") == EXPECTED
    assert "Exclusive mode: changes not committed are dropped" in out, out
    assert "+   services {" in out, out
    assert '+   vrf "T10" {' in out, out
    assert "+       linux-vrf t10" in out, out
    lines = [line.strip() for line in out.splitlines()]
    assert '/configure services domain "dc" transport vxlan' in lines, out
    assert "+           transport {" in out, out
    assert '/configure vrf "T10"' in lines, out
    assert "linux-vrf t10" in lines, out
    assert 'vpls "bd100" irb anycast "gw" ipv4 [10.0.100.1]' in lines, out
    assert '/configure services vpls "bd100" domain "dc" evpn vni 100' in lines, out
    assert rejections(out) == [
        "% quit-config works at the root, go there with exit all"
    ], out
    assert "Left the exclusive mode" in left, left
    expect(check_irb_resolved, r1)


def test_info_formats(tgen):
    "info as a tree, json, xml, with detail, of running and of a leaf."
    r1 = tgen.gears["r1"]
    tree = body(md_ok(r1, ["info /configure services"]))
    assert tree.splitlines()[0] == '    domain "dc" {', tree
    assert '    vpls "bd100" {' in tree.splitlines(), tree
    tree = body(md_ok(r1, ["info /configure vrf"]))
    assert 'vrf "T10" {' in [line.strip() for line in tree.splitlines()], tree

    data = json.loads(body(md_ok(r1, ["info json /configure services"])))
    assert data == {MODULE: EXPECTED_SERVICES}, data
    xml = body(md_ok(r1, ["info xml /configure vrf T10 linux-vrf"]))
    assert "<linux-vrf>t10</linux-vrf>" in xml, xml

    plain = body(md_ok(r1, ['info /configure services domain "dc"']))
    detail = body(md_ok(r1, ['info detail /configure services domain "dc"']))
    assert "admin-state" not in plain, plain
    assert "admin-state enable" in detail, detail

    leaf = body(md_ok(r1, ["info " + VRF + " linux-vrf"]))
    assert leaf == "    linux-vrf t10", leaf
    leaf = body(md_ok(r1, ["info " + BD + ' irb anycast "gw" ipv4']))
    assert leaf == "    ipv4 [10.0.100.1]", leaf


def test_refused_commit(tgen):
    """A commit mgmtd refuses keeps the edits in the candidate and running
    as it was. discard drops them. A refused commit ends a vtysh -c run, so
    this runs on a terminal."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config exclusive"},
            {"send": '/configure services vpls "bd200" domain "dc" evpn'},
            {"send": "commit"},
            {"send": "info candidate /configure services"},
            {"send": "discard"},
            {"send": "info candidate /configure services"},
            {"send": "exit all"},
            {"send": "quit-config"},
        ],
    )
    assert "% Configuration failed." in res[3], res[3]
    assert 'Mandatory node "vni"' in res[3], res[3]
    assert "*(ex)[/configure services vpls" in res[3], res[3]
    assert 'vpls "bd200" {' in res[4], res[4]
    assert 'vpls "bd200" {' not in res[6], res[6]
    assert config(r1) == EXPECTED
    assert config(r1, "candidate") == EXPECTED


def test_leaf_list_delete_discard(tgen):
    """[a b] replaces a leaf-list, a single value adds one, delete takes a
    value, a leaf or an entry away, discard of a path puts running back
    there only."""
    r1 = tgen.gears["r1"]
    gw = BD + ' irb anycast "gw"'
    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            gw + " ipv4 [10.0.100.2 10.0.100.3]",
            "info flat " + gw + " ipv4",
            gw + " ipv4 10.0.100.4",
            "info flat " + gw + " ipv4",
            "delete " + gw + " ipv4 10.0.100.3",
            "info flat " + gw + " ipv4",
            "delete " + BD + " irb unsolicited-neighbor-learning",
            "compare flat",
            "compare summary",
            "discard " + gw,
            "info flat " + gw + " ipv4",
            "discard",
            "compare summary",
            "quit-config",
        ],
    )
    lines = [line.strip() for line in out.splitlines()]
    assert "ipv4 [10.0.100.2 10.0.100.3]" in lines, out
    assert "ipv4 [10.0.100.2 10.0.100.3 10.0.100.4]" in lines, out
    assert "ipv4 [10.0.100.2 10.0.100.4]" in lines, out
    assert "ipv4 [10.0.100.1]" in lines, out
    assert "-   " + 'services vpls "bd100" irb' in out or any(
        line.startswith("-") and "unsolicited-neighbor-learning enable" in line
        for line in out.splitlines()
    ), out
    assert summaries(out) == [
        "Added 2, deleted 2, modified 0",
        "Added 0, deleted 0, modified 0",
    ], out
    assert config(r1) == EXPECTED

    out = md(r1, ["edit-config exclusive", "delete " + gw + " ipv4 192.0.2.99"])
    assert "% Nothing to delete: 192.0.2.99 is not set" in out, out


def summaries(out):
    "The lines of compare summary in out, in their order."
    return [line.strip() for line in out.splitlines() if line.startswith("Added ")]


def test_compare_summary_counts_entries_and_presence(tgen):
    """compare summary counts what compare marks: a list entry, a presence
    container and each leaf and leaf-list value, each once. A new domain
    with its VXLAN transport is two additions (the entry and vxlan, the
    container transport only holds it), a removed anycast entry with its
    MAC and one address three deletions."""
    r1 = tgen.gears["r1"]
    gw = BD + ' irb anycast "gw"'
    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            '/configure services domain "dc2" transport vxlan',
            "exit all",
            "compare summary",
            "compare",
            "discard",
            "delete " + gw,
            "compare summary",
            "discard",
            "compare summary",
            "quit-config",
        ],
    )
    assert summaries(out) == [
        "Added 2, deleted 0, modified 0",
        "Added 0, deleted 3, modified 0",
        "Added 0, deleted 0, modified 0",
    ], out
    added = [line for line in out.splitlines() if line.startswith("+")]
    assert any('domain "dc2"' in line for line in added), out
    assert any("vxlan" in line for line in added), out
    assert config(r1) == EXPECTED


def test_implicit_workflow(tgen):
    """configure exclusive stays below /configure: navigation out of it is
    refused, commands with an absolute path run, exit at its top and exit
    all leave the mode. A refusal ends its vtysh -c run."""
    r1 = tgen.gears["r1"]
    refused = "% The configure workflow stays below /configure"
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "configure exclusive",
            "pwd",
            "vrf T10",
            "pwd",
            "top",
            "pwd",
            "/state",
        ],
    )
    lines = body(out).splitlines()
    assert status != 0, out
    assert lines[0] == "/configure", out
    assert lines[1] == '/configure vrf "T10"', out
    assert lines[2] == "/configure", out
    assert out.count(refused) == 1, out
    status, out = vtysh_lines(r1, ["/!md-cli", "configure exclusive", "/"])
    assert status != 0 and out.count(refused) == 1, out

    out = md_ok(
        r1,
        [
            "configure exclusive",
            "info /state services vpls bd100 irb svi-state",
            "exit",
            "pwd",
        ],
    )
    assert "svi-state resolved" in out, out
    assert "Left the exclusive mode" in out, out
    assert body(out).splitlines()[-1] == "/", out

    out = md(r1, ["configure exclusive", "services", "exit all", "pwd"])
    assert "Left the exclusive mode" in out, out
    assert body(out).splitlines()[-1] == "/", out


def test_read_only(tgen):
    """read-only reads the candidate and changes nothing. Each refusal ends
    its vtysh -c run, so each refused line runs on its own."""
    r1 = tgen.gears["r1"]
    for line in (
        VRF + " linux-vrf t99",
        '/configure vrf "T99"',
        "delete " + VRF,
    ):
        status, out = vtysh_lines(r1, ["/!md-cli", "edit-config read-only", line])
        assert status != 0, out
        assert "% The read-only mode cannot change the configuration" in out, out
    status, out = vtysh_lines(r1, ["/!md-cli", "edit-config read-only", "commit"])
    assert status != 0, out
    assert "% Not in a configuration mode that changes the candidate" in out, out
    out = md_ok(
        r1, ["edit-config read-only", "info " + VRF + " linux-vrf", "quit-config"]
    )
    assert "linux-vrf t10" in out, out
    assert config(r1, "candidate") == EXPECTED


def test_global_mode(tgen):
    """global edits the shared candidate without a lock: the legacy CLI
    configures meanwhile, the commit takes the locks for its length."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"send": '/configure vrf "T30" linux-vrf t30'},
            {
                "shell": "vtysh -c 'configure terminal'"
                " -c 'affinity-map legacy bit-position 7'"
            },
            {"send": "commit"},
            {"send": "quit-config"},
        ],
    )
    assert "Global mode" in res[1], res[1]
    assert "%" not in res[3], res[3]
    assert "%" not in res[4], res[4]
    assert "T30" in vrfs(r1)
    running = r1.vtysh_cmd("show running-config")
    assert "affinity-map legacy bit-position 7" in running, running
    configure(r1, ['delete /configure vrf "T30"'])
    r1.vtysh_cmd("configure terminal\nno affinity-map legacy")
    assert config(r1) == EXPECTED


def test_sessions_exclude(tgen):
    """No exclusive session next to a global or exclusive one, no global
    one next to an exclusive one, read-only always. A session that ends
    drops what it did not commit and gives the mode free."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"shell": "vtysh -c '/!md-cli' -c 'edit-config exclusive'"},
            {"send": "quit-config"},
            {"send": "edit-config exclusive"},
            {"send": VRF + " linux-vrf t11"},
            {"shell": "vtysh -c '/!md-cli' -c 'edit-config global'"},
            {
                "shell": "vtysh -c '/!md-cli' -c 'edit-config read-only' -c 'quit-config'"
            },
        ],
    )
    assert "% Another session is in the global mode" in res[2], res[2]
    assert "% Another session is in the exclusive mode" in res[6], res[6]
    assert "Read-only mode" in res[7] and "%" not in res[7], res[7]

    # the terminal is gone: its edit is dropped, exclusive is free again,
    # once mgmtd has handled the end of the terminal's connection
    def released():
        if config(r1, "candidate") != EXPECTED:
            return "the candidate holds the terminal's edit"
        status, out = vtysh_lines(
            r1, ["/!md-cli", "edit-config exclusive", "quit-config"]
        )
        if status or rejections(out):
            return "exclusive is not free (exit %s): %s" % (status, out)
        return None

    expect(released)


def test_state(tgen):
    "/state in operational mode and in a configuration mode."
    r1 = tgen.gears["r1"]
    expect(check_irb_resolved, r1)
    state = BD.replace("/configure", "/state") + " irb"
    out = md_ok(r1, ["info " + state])
    assert "svi-state resolved" in out, out
    assert "oper-svi vlan100" in out, out
    out = md_ok(r1, [state, "pwd", "info flat", "back", "pwd"])
    assert state in out, out
    assert "svi-state resolved" in out, out
    out = md_ok(r1, ["edit-config global", "info " + state + " svi-state"])
    assert "svi-state resolved" in out, out


def test_show_context(tgen):
    """/show: a whole show command of the legacy CLI runs, the start of one
    is a context, the words that follow complete it."""
    r1 = tgen.gears["r1"]
    out = md(
        r1,
        [
            "show ip route 10.10.10.10/32",
            "/show ip",
            "pwd",
            "route 10.10.10.10/32",
            "back",
            "pwd",
            "exit all",
            "pwd",
            "/show bogus",
        ],
    )
    assert out.count("10.10.10.10/32") >= 2, out
    lines = body(out).splitlines()
    assert "/show ip" in lines, out
    assert "/show" in lines, out
    assert "/" in lines, out
    assert lines[-1] == "% Unknown command: show bogus", out

    # a refusal ends the vtysh -c run, the whole command runs in a run of its own
    out = md(r1, ["configure exclusive", "/show ip"])
    assert "% The configure workflow stays below /configure" in out, out
    out = md_ok(r1, ["configure exclusive", "/show ip route 10.10.10.10/32"])
    assert "10.10.10.10/32" in out, out


def test_switch_from_md_cli(tgen):
    """// runs one legacy command, or switches and comes back, and the
    MD-CLI context stays."""
    r1 = tgen.gears["r1"]
    out = md(
        r1,
        [
            "edit-config exclusive",
            VRF,
            "//show running-config",
            "pwd",
            "//",
            "show version",
            "//",
            "pwd",
            "quit-config",
            "exit all",
            "quit-config",
        ],
    )
    assert "yang-config json" in out, out
    assert "Now in the legacy CLI" in out, out
    assert "Model-driven top-level nodes are read-only here" in out, out
    assert "FRRouting" in out, out
    assert out.count('/configure vrf "T10"') == 2, out


def test_switch_from_legacy_cli(tgen):
    """From the legacy CLI, //<command> runs one MD-CLI command and the
    legacy context stays, /!md-cli and /!legacy-cli switch for good."""
    r1 = tgen.gears["r1"]
    status, out = vtysh_lines(
        r1,
        [
            "configure terminal",
            "interface lo",
            "//info /configure vrf T10 linux-vrf",
            "description md-cli-switch",
            "/!md-cli",
            "pwd",
            "/!legacy-cli",
            "description md-cli-switch2",
        ],
    )
    logger.info("%s", out)
    assert not rejections(out), out
    assert "linux-vrf t10" in out, out
    text = r1.vtysh_cmd("show running-config")
    assert " description md-cli-switch2" in text.splitlines(), text
    r1.vtysh_cmd("configure terminal\ninterface lo\nno description")


def test_terminal(tgen):
    """On a terminal: the prompt with mode, workflow and the * of changes not
    committed, ? lists the words with their YANG description, a tab
    completes one, exit at the operational root leaves vtysh."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config exclusive"},
            {"send": VRF + " linux-vrf t12"},
            {"send": VRF + " ?", "end": "", "until": "linux-vrf"},
            {"send": "\x15" + VRF + " linux-v\t", "end": "", "until": "linux-vrf "},
            {"send": "\x15discard"},
            {"send": "quit-config"},
            {"send": "configure exclusive"},
            {"send": "exit all"},
            {"send": "exit", "until": "never"},
        ],
    )
    assert "[/]\nadmin@r1# " in res[0], res[0]
    assert "(ex)[/]\nadmin@r1# " in res[1], res[1]
    assert "*(ex)[/]\nadmin@r1# " in res[2], res[2]
    words = {}
    for line in res[3].splitlines():
        if line.startswith("  "):
            word, _, doc = line.strip().partition(" ")
            words[word] = doc.strip()
    assert "linux-vrf" in words and "type" in words, words
    assert "linux-vrf " in res[4], res[4]
    assert "\n(ex)[/]\n" in res[5], res[5]
    assert "[ex:/configure]\nadmin@r1# " in res[7], res[7]
    assert res[9].endswith("<EOF>"), res[9]
    assert config(r1, "candidate") == EXPECTED


def test_prompt_after_each_line(tgen):
    """On a terminal the prompt after every kind of line: a change marks the
    candidate, a change undone by hand keeps the mark until a commit finds
    nothing to commit, a refused line and a show line keep the place, and
    the line after them runs at the place the prompt showed."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config exclusive"},
            {"send": VRF + " linux-vrf t41"},
            {"send": VRF + " linux-vrf t10"},
            {"send": "commit"},
            {"send": "/configure bogus-word"},
            {"send": "/configure services"},
            {"send": "/show ip"},
            {"send": "route 10.10.10.10/32"},
            {"send": "exit all"},
            {"send": "quit-config"},
        ],
    )
    assert "\n(ex)[/]\nadmin@r1# " in res[1], res[1]
    assert "*(ex)[/]\nadmin@r1# " in res[2], res[2]
    assert "*(ex)[/]\nadmin@r1# " in res[3], res[3]
    assert "\n(ex)[/]\nadmin@r1# " in res[4], res[4]
    assert "%" in res[5] and "\n(ex)[/]\nadmin@r1# " in res[5], res[5]
    assert "\n(ex)[/configure services]\nadmin@r1# " in res[6], res[6]
    assert "\n(ex)[/show ip]\nadmin@r1# " in res[7], res[7]
    assert "directly connected" in res[8], res[8]
    assert "\n(ex)[/show ip]\nadmin@r1# " in res[8], res[8]
    assert "\n(ex)[/]\nadmin@r1# " in res[9], res[9]
    assert "\n[/]\nadmin@r1# " in res[10], res[10]
    assert config(r1, "candidate") == EXPECTED


def test_info_sources(tgen):
    """In a configuration mode info shows the candidate, info running and
    info intended show running, info candidate the candidate, compare
    full-context gives each changed leaf its absolute path."""
    r1 = tgen.gears["r1"]
    vrf = VRF + " linux-vrf"
    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            vrf + " t13",
            "info " + vrf,
            "info running " + vrf,
            "info intended " + vrf,
            "info candidate " + vrf,
            "compare full-context",
            "discard",
            "quit-config",
        ],
    )
    lines = [line.strip() for line in body(out).splitlines()]
    assert lines[:4] == [
        "linux-vrf t13",
        "linux-vrf t10",
        "linux-vrf t10",
        "linux-vrf t13",
    ], out
    diff = [" ".join(line.split()) for line in lines[4:6]]
    assert diff == [
        "- " + VRF + " linux-vrf t10",
        "+ " + VRF + " linux-vrf t13",
    ], out
    assert config(r1) == EXPECTED
    assert config(r1, "candidate") == EXPECTED


def test_commit_takes_no_arguments(tgen):
    """commit confirmed is not there: commit with arguments is refused and
    leaves running alone, so do validate, pwd, top and quit-config with
    arguments."""
    r1 = tgen.gears["r1"]
    clear(r1)
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config exclusive",
            '/configure vrf "T60" linux-vrf t60',
            "commit confirmed 60",
        ],
    )
    assert status != 0, out
    assert "% commit takes no arguments" in out, out
    assert config(r1) == EMPTY, "commit confirmed committed: %s" % (config(r1),)
    for line in ("validate now", "pwd x", "top x"):
        status, out = vtysh_lines(r1, ["/!md-cli", "edit-config exclusive", line])
        assert status != 0 and "takes no arguments" in out, out
    status, out = vtysh_lines(
        r1, ["/!md-cli", "edit-config exclusive", "quit-config x"]
    )
    assert status != 0 and "takes no arguments" in out, out
    assert config(r1, "candidate") == EMPTY


def test_refused_line_stops_script(tgen):
    """vtysh -c stops at a line the MD-CLI refuses and fails: the commit
    after it does not commit the lines before it alone."""
    r1 = tgen.gears["r1"]
    clear(r1)
    status, out = vtysh_lines(
        r1,
        [
            "/!md-cli",
            "edit-config exclusive",
            '/configure vrf "T61" linux-vrf t61',
            '/configure vrf "T61" no-such-leaf 1',
            "commit",
            "quit-config",
        ],
    )
    assert status != 0, out
    assert config(r1) == EMPTY, "the commit after the refused line ran: %s" % (
        config(r1),
    )
    assert config(r1, "candidate") == EMPTY


def test_mistyped_switch_stops_script(tgen):
    """vtysh -c stops at an engine switch vtysh itself refuses (a mistyped
    engine, no engine, words after the engine) and fails: the commit after
    it does not run."""
    r1 = tgen.gears["r1"]
    for switch in ("/!legcy-cli", "/!", "/!md-cli discard"):
        clear(r1)
        status, out = vtysh_lines(
            r1,
            [
                "/!md-cli",
                "edit-config exclusive",
                '/configure vrf "T61" linux-vrf t61',
                switch,
                "commit",
                "quit-config",
            ],
        )
        assert status != 0, out
        assert "/!legacy-cli or /!md-cli" in out, out
        assert config(r1) == EMPTY, "the commit after %s ran: %s" % (
            switch,
            config(r1),
        )
        assert config(r1, "candidate") == EMPTY


def test_clear(tgen):
    "delete of the whole tree commits, info shows nothing."
    r1 = tgen.gears["r1"]
    clear(r1)
    out = md_ok(r1, ["info /configure services", "info /configure vrf"])
    assert body(out) == "", out


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
