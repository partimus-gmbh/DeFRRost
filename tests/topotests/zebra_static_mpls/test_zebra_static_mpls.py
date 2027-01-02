#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
zebra's static MPLS configuration held by mgmtd under
/frr-router:router/mpls: static LSPs, FEC to label bindings, the global
and the dynamic label block, and static pseudowires.

Each list and block is created, changed and deleted in the MD-CLI, and
every state is checked twice: in mgmtd's running datastore and in zebra's
own state:

- a static LSP by its nexthops in "show mpls table json",
- a FEC binding by its label in "show mpls fec",
- the global label block by "show mpls status",
- the dynamic label block by "show debugging label-table json",
- a static pseudowire by "show mpls pseudowires detail json".

frr.conf sets one entry of each at the start. A mgmtd restarted alone with
a frr.conf whose frr-router holds other entries replaces zebra's entries:
an entry the file no longer has goes, a changed one takes the file's
values, a new one comes.

A static pseudowire and an LDP pseudowire may name one interface. The one
zebra holds first keeps it, the static one waits for the name and comes
when the LDP one goes, and LDP's removal of a name it never got leaves the
static pseudowire alone.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import re
import signal

import pytest
from lib.md_cli import md_ok
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    datastore,
    native_edit_ok,
    native_edit_refused,
)
from lib.mgmt_edit import refused as refused_answer
from lib.mgmt_edit import vtysh_lines
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.mgmtd, pytest.mark.ldpd]

MPLS = "/frr-router:router/mpls"
# the MD-CLI path of MPLS
MD = "/configure router mpls"
FRR_CONF = "/etc/frr/frr.conf"

# the interface configuration frr.conf always has
BASE = """interface r1-eth0
 ip address 192.0.2.1/24
 ipv6 address 2001:db8::1/64
exit
!
"""

# the pseudowire interfaces
PW_IFACES = ("mpw0", "mpw1", "mpw2")

# the label blocks zebra uses without configuration
GLOBAL_DEFAULT = (8000, 50000)
DYNAMIC_DEFAULT = (16, 1048575)

# the state:
# lsp: {in-label: {nexthop: out-label}}
# fec: {prefix: label}
# global, dynamic: (start, end) or None
# pw: {name: {"labels": (local, remote) or None, "neighbor": address or
#      None, "cword": bool}}
# Labels are strings: a number, "implicit-null" or "explicit-null".
EMPTY = {"lsp": {}, "fec": {}, "global": None, "dynamic": None, "pw": {}}


def pw(labels=None, neighbor=None, cword=True):
    return {"labels": labels, "neighbor": neighbor, "cword": cword}


START = {
    "lsp": {100: {"192.0.2.2": "200"}},
    "fec": {"10.1.1.0/24": "300"},
    "global": (17000, 17999),
    "dynamic": (5000, 5999),
    "pw": {"mpw0": pw((1000, 2000), "192.0.2.2", False)},
}

_state = {}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for name in PW_IFACES:
        r1.cmd_raises("ip link add %s type dummy" % name)
        r1.cmd_raises("ip link set %s up" % name)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), extra_daemons=["ldpd"])
    tgen.start_router()
    config_loads_ok(r1)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def r1(tgen):
    return tgen.gears["r1"]


def copy(state):
    "A copy of state that shares no dict with it."
    return {
        "lsp": {k: dict(v) for k, v in state["lsp"].items()},
        "fec": dict(state["fec"]),
        "global": state["global"],
        "dynamic": state["dynamic"],
        "pw": {k: dict(v) for k, v in state["pw"].items()},
    }


def label_text(value):
    "A label of the datastore or the configuration as the state holds it."
    return str(value)


def datastore_state(router):
    "What mgmtd's running datastore holds under /frr-router:router/mpls."
    data = datastore(router, "running", MPLS).get("frr-router:mpls", {})
    got = copy(EMPTY)
    for lsp in data.get("static-lsp", []):
        got["lsp"][int(lsp["in-label"])] = {
            nh["address"]: label_text(nh["out-label"]) for nh in lsp.get("next-hop", [])
        }
    for fec in data.get("fec-binding", []):
        got["fec"][fec["prefix"]] = label_text(fec["label"])
    for key, name in (
        ("global", "global-label-block"),
        ("dynamic", "dynamic-label-block"),
    ):
        if name in data:
            got[key] = (int(data[name]["start"]), int(data[name]["end"]))
    for entry in data.get("pseudowire", []):
        labels = entry.get("local-label"), entry.get("remote-label")
        got["pw"][entry["interface"]] = pw(
            (int(labels[0]), int(labels[1])) if labels[0] is not None else None,
            entry.get("neighbor"),
            entry.get("control-word", True),
        )
    return got


def label_data(label):
    "A label of the state as frr-router's data holds it."
    return int(label) if label.isdigit() else label


def mpls_data(state):
    "frr-router's mpls holding state."
    data = {}
    if state["lsp"]:
        data["static-lsp"] = [
            {
                "in-label": label,
                "next-hop": [
                    {"address": nh, "out-label": label_data(out)}
                    for nh, out in sorted(nexthops.items())
                ],
            }
            for label, nexthops in sorted(state["lsp"].items())
        ]
    if state["fec"]:
        data["fec-binding"] = [
            {"prefix": prefix, "label": label_data(label)}
            for prefix, label in sorted(state["fec"].items())
        ]
    for key, name in (
        ("global", "global-label-block"),
        ("dynamic", "dynamic-label-block"),
    ):
        if state[key]:
            data[name] = {"start": state[key][0], "end": state[key][1]}
    pws = []
    for name, entry in sorted(state["pw"].items()):
        item = {"interface": name}
        if entry["labels"]:
            item["local-label"], item["remote-label"] = entry["labels"]
        if entry["neighbor"]:
            item["neighbor"] = entry["neighbor"]
        if not entry["cword"]:
            item["control-word"] = False
        pws.append(item)
    if pws:
        data["pseudowire"] = pws
    return data


def out_label(label, nexthop):
    "The label zebra puts on the wire for a configured out-label."
    if label == "implicit-null":
        return 3
    if label == "explicit-null":
        return 2 if ":" in nexthop else 0
    return int(label)


def fec_label(label, prefix):
    "The label 'show mpls fec' shows for a configured binding."
    if label == "explicit-null":
        return "IPv6 Explicit Null" if ":" in prefix else "IPv4 Explicit Null"
    return label


def zebra_lsps(router):
    "zebra's static LSPs: {in-label: {nexthop: out-label}}."
    table = json.loads(router.vtysh_cmd("show mpls table json") or "{}")
    got = {}
    for entry in table.values():
        nexthops = {
            nh["nexthop"]: nh.get("outLabel")
            for nh in entry.get("nexthops", [])
            if nh.get("type") == "Static"
        }
        if nexthops:
            got[int(entry["inLabel"])] = nexthops
    return got


def zebra_fecs(router):
    "zebra's FECs: {prefix: label as shown}."
    got = {}
    prefix = None
    for line in router.vtysh_cmd("show mpls fec").splitlines():
        if line and not line.startswith(" "):
            prefix = line.strip()
        elif prefix and line.strip().startswith("Label: "):
            got[prefix] = line.strip()[len("Label: ") :].split(",")[0]
    return got


def zebra_global_block(router):
    "The global label block zebra uses: (start, end) or None."
    out = router.vtysh_cmd("show mpls status")
    found = re.search(r"Global label block: lower-bound (\d+), upper-bound (\d+)", out)
    return (int(found.group(1)), int(found.group(2))) if found else None


def zebra_dynamic_block(router):
    "The dynamic label block zebra uses: (start, end)."
    out = json.loads(router.vtysh_cmd("show debugging label-table json"))
    block = out["dynamicBlock"]
    return (block["lowerBound"], block["upperBound"])


def zebra_pws(router):
    "zebra's pseudowires: {name: {protocol, labels, neighbor, cword}}."
    out = json.loads(router.vtysh_cmd("show mpls pseudowires detail json"))
    got = {}
    for entry in out.get("pw", []):
        local, remote = entry.get("localLabel"), entry.get("remoteLabel")
        got[entry["interface"]] = {
            "protocol": entry.get("protocol"),
            "labels": (local, remote) if local != "-" and remote != "-" else None,
            "neighbor": None if entry.get("neighbor") == "-" else entry.get("neighbor"),
            "cword": entry.get("controlWord"),
        }
    return got


def compare(what, got, want, wrong):
    if got != want:
        wrong.append("%s: %s, not %s" % (what, got, want))


def zebra_wrong(router, state, ldp_names=()):
    "What zebra's own state has other than state."
    wrong = []
    want = {
        label: {nh: out_label(out, nh) for nh, out in nexthops.items()}
        for label, nexthops in state["lsp"].items()
    }
    compare("zebra lsp", zebra_lsps(router), want, wrong)
    want = {prefix: fec_label(label, prefix) for prefix, label in state["fec"].items()}
    compare("zebra fec", zebra_fecs(router), want, wrong)
    compare(
        "zebra global block",
        zebra_global_block(router),
        state["global"] or GLOBAL_DEFAULT,
        wrong,
    )
    compare(
        "zebra dynamic block",
        zebra_dynamic_block(router),
        state["dynamic"] or DYNAMIC_DEFAULT,
        wrong,
    )
    pws = zebra_pws(router)
    want = {}
    for name, entry in state["pw"].items():
        if name in ldp_names:
            continue
        want[name] = dict(entry, protocol="static")
    have = {name: entry for name, entry in pws.items() if name not in ldp_names}
    compare("zebra pw", have, want, wrong)
    for name in ldp_names:
        protocol = pws.get(name, {}).get("protocol")
        if protocol != "ldp":
            wrong.append("zebra pw %s: protocol %s, not ldp" % (name, protocol))
    return wrong


@retry(retry_timeout=30)
def wait_state(router, state, ldp_names):
    """mgmtd's running datastore and zebra hold state. zebra holds the
    pseudowires of ldp_names as LDP's."""
    wrong = []
    compare("datastore", datastore_state(router), state, wrong)
    wrong += zebra_wrong(router, state, ldp_names)
    return None if not wrong else "; ".join(wrong)


def state_ok(router, state, ldp_names=()):
    wrong = wait_state(router, state, ldp_names)
    assert wrong is None, "%s: %s" % (router.name, wrong)
    _state.clear()
    _state.update(copy(state))


def current():
    return copy(_state)


def configure(router, *lines):
    "Configure lines of ldpd and of debugging through vtysh."
    config(router, "configure terminal\n%s\nend\n" % "\n".join(lines))


def md(router, *lines):
    """Commit lines below the MD-CLI's mpls of frr-router ("delete" before
    one deletes it) in an exclusive session of their own."""
    full = [
        "delete %s %s" % (MD, line[7:])
        if line.startswith("delete ")
        else MD + " " + line
        for line in lines
    ]
    md_ok(
        router, ["edit-config exclusive"] + full + ["commit", "exit all", "quit-config"]
    )


def block(kind, start, end):
    "The MD-CLI lines that set the kind (global or dynamic) label block."
    return [
        "%s-label-block start %d" % (kind, start),
        "%s-label-block end %d" % (kind, end),
    ]


def refused(router, lines, why):
    """mgmtd refuses the line or lines below the MD-CLI's mpls, committed
    at once, with why in its answer, and nothing changes."""
    if isinstance(lines, str):
        lines = [lines]
    before = current()
    status, out = vtysh_lines(
        router,
        ["/!md-cli", "edit-config exclusive"]
        + [MD + " " + line for line in lines]
        + ["commit", "quit-config"],
    )
    refused_answer(router, " and ".join(lines), status, out, why)
    state_ok(router, before)


def test_start(r1):
    "frr.conf's entries hold at the start."
    state_ok(r1, START)


def test_static_lsp(r1):
    """Static LSPs: a nexthop added, its out-label changed, both kinds of
    null labels, one nexthop deleted, an LSP deleted, and the last nexthop
    deleted with its LSP."""
    state = current()
    md(r1, "static-lsp 100 next-hop 2001:db8::2 out-label implicit-null")
    state["lsp"][100]["2001:db8::2"] = "implicit-null"
    state_ok(r1, state)

    md(r1, "static-lsp 100 next-hop 192.0.2.2 out-label 201")
    state["lsp"][100]["192.0.2.2"] = "201"
    state_ok(r1, state)

    md(
        r1,
        "static-lsp 101 next-hop 192.0.2.3 out-label explicit-null",
        "static-lsp 102 next-hop 2001:db8::3 out-label explicit-null",
    )
    state["lsp"][101] = {"192.0.2.3": "explicit-null"}
    state["lsp"][102] = {"2001:db8::3": "explicit-null"}
    state_ok(r1, state)

    md(r1, "delete static-lsp 100 next-hop 192.0.2.2")
    del state["lsp"][100]["192.0.2.2"]
    state_ok(r1, state)

    md(r1, "delete static-lsp 101")
    del state["lsp"][101]
    state_ok(r1, state)

    md(r1, "delete static-lsp 100")
    del state["lsp"][100]
    state_ok(r1, state)


def test_fec_binding(r1):
    """FEC bindings: one added per family, a label changed, explicit-null,
    a prefix with host bits stored as its network, a label two prefixes
    would share refused, and deletes."""
    state = current()
    md(r1, "fec-binding 2001:db8:5::/64 label implicit-null")
    state["fec"]["2001:db8:5::/64"] = "implicit-null"
    state_ok(r1, state)

    md(r1, "fec-binding 10.1.1.0/24 label 301")
    state["fec"]["10.1.1.0/24"] = "301"
    state_ok(r1, state)

    md(r1, "fec-binding 10.1.2.0/24 label explicit-null")
    state["fec"]["10.1.2.0/24"] = "explicit-null"
    state_ok(r1, state)

    md(r1, "fec-binding 10.1.4.1/24 label 400")
    state["fec"]["10.1.4.0/24"] = "400"
    state_ok(r1, state)

    refused(r1, "fec-binding 10.1.3.0/24 label 301", "bound to another prefix")

    md(r1, "delete fec-binding 10.1.2.0/24")
    del state["fec"]["10.1.2.0/24"]
    state_ok(r1, state)

    md(r1, "delete fec-binding 10.1.4.0/24")
    del state["fec"]["10.1.4.0/24"]
    state_ok(r1, state)


def test_global_label_block(r1):
    """The global label block: changed, deleted (zebra back at the
    default), set to the default, set again, and an end below the start
    refused."""
    state = current()
    md(r1, *block("global", 18000, 18999))
    state["global"] = (18000, 18999)
    state_ok(r1, state)

    md(r1, "delete global-label-block")
    state["global"] = None
    state_ok(r1, state)

    md(r1, *block("global", *GLOBAL_DEFAULT))
    state["global"] = GLOBAL_DEFAULT
    state_ok(r1, state)

    md(r1, *block("global", 17000, 17999))
    state["global"] = (17000, 17999)
    state_ok(r1, state)

    refused(r1, block("global", 18000, 17000), "below its start")


def test_dynamic_label_block(r1):
    """The dynamic label block: changed, set to the full range, set again,
    deleted, set again, and an end below the start refused."""
    state = current()
    md(r1, *block("dynamic", 6000, 6999))
    state["dynamic"] = (6000, 6999)
    state_ok(r1, state)

    md(r1, *block("dynamic", *DYNAMIC_DEFAULT))
    state["dynamic"] = DYNAMIC_DEFAULT
    state_ok(r1, state)

    md(r1, *block("dynamic", 7000, 7999))
    state["dynamic"] = (7000, 7999)
    state_ok(r1, state)

    md(r1, "delete dynamic-label-block")
    state["dynamic"] = None
    state_ok(r1, state)

    md(r1, *block("dynamic", 5000, 5999))
    state["dynamic"] = (5000, 5999)
    state_ok(r1, state)

    refused(r1, block("dynamic", 7000, 6000), "below its start")


def pw_lines(name, *lines):
    "The MD-CLI lines that set lines below the pseudowire name."
    path = 'pseudowire "%s"' % name
    if not lines:
        return [path]
    return [
        "delete %s %s" % (path, line[7:])
        if line.startswith("delete ")
        else "%s %s" % (path, line)
        for line in lines
    ]


def test_pseudowire(r1):
    """Static pseudowires: one created without anything, its labels and
    neighbor set and changed in both families, the control word off, on
    and deleted, labels and neighbor deleted, the pseudowire deleted."""
    state = current()
    md(r1, *pw_lines("mpw1"))
    state["pw"]["mpw1"] = pw()
    state_ok(r1, state)

    md(
        r1,
        *pw_lines(
            "mpw1", "local-label 1100", "remote-label 2100", "neighbor 2001:db8::2"
        )
    )
    state["pw"]["mpw1"] = pw((1100, 2100), "2001:db8::2")
    state_ok(r1, state)

    md(
        r1,
        *pw_lines("mpw1", "local-label 1101", "remote-label 2101", "neighbor 192.0.2.3")
    )
    state["pw"]["mpw1"] = pw((1101, 2101), "192.0.2.3")
    state_ok(r1, state)

    md(r1, *pw_lines("mpw1", "control-word false"))
    state["pw"]["mpw1"]["cword"] = False
    state_ok(r1, state)

    md(r1, *pw_lines("mpw1", "control-word true"))
    state["pw"]["mpw1"]["cword"] = True
    state_ok(r1, state)

    md(r1, *pw_lines("mpw1", "control-word false"))
    state["pw"]["mpw1"]["cword"] = False
    state_ok(r1, state)

    md(r1, *pw_lines("mpw1", "delete control-word"))
    state["pw"]["mpw1"]["cword"] = True
    state_ok(r1, state)

    md(
        r1,
        *pw_lines(
            "mpw1", "delete local-label", "delete remote-label", "delete neighbor"
        )
    )
    state["pw"]["mpw1"] = pw()
    state_ok(r1, state)

    md(r1, 'delete pseudowire "mpw1"')
    del state["pw"]["mpw1"]
    state_ok(r1, state)


# the static pseudowire mpw2
PW2 = pw_lines("mpw2", "local-label 1200", "remote-label 2200", "neighbor 192.0.2.4")

LDP = """mpls ldp
 router-id 1.1.1.1
exit
l2vpn CUST type vpls
 member pseudowire mpw2
  neighbor lsr-id 2.2.2.2
  pw-id 200
 exit
exit"""


def ldp_member(router, on):
    if on:
        configure(router, *LDP.splitlines())
    else:
        configure(router, "l2vpn CUST type vpls", " no member pseudowire mpw2", "exit")


def zebra_log(router):
    return router.net.getLog("log", "zebra") or ""


# zebra's lines for LDP's delete of mpw2: refused, or a static mpw2 deleted
LDP_DELETE_REFUSED = "pseudowire mpw2 not found [ZEBRA_PW_DELETE]"
STATIC_DELETED = "deleting pseudowire mpw2 protocol static"


@retry(retry_timeout=30)
def ldp_delete_handled(router, since):
    "zebra logged its answer to LDP's delete of mpw2 after since."
    log = zebra_log(router)[since:]
    if LDP_DELETE_REFUSED in log or STATIC_DELETED in log:
        return None
    return "no answer of zebra to LDP's delete of mpw2 in its log"


def test_pseudowire_name_held_by_ldp(r1):
    """LDP holds mpw2: a static pseudowire of that name is configured and
    waits, and comes with its configuration when LDP lets the name go.
    LDP asks for the name again and does not get it, and its removal of
    the name leaves the static pseudowire in place."""
    state = current()
    configure(r1, "debug zebra pseudowires")
    ldp_member(r1, True)
    state_ok(r1, state, ldp_names=("mpw2",))

    md(r1, *PW2)
    state["pw"]["mpw2"] = pw((1200, 2200), "192.0.2.4")
    state_ok(r1, state, ldp_names=("mpw2",))

    ldp_member(r1, False)
    state_ok(r1, state)

    ldp_member(r1, True)
    state_ok(r1, state)

    since = len(zebra_log(r1))
    ldp_member(r1, False)
    wrong = ldp_delete_handled(r1, since)
    assert wrong is None, "%s: %s" % (r1.name, wrong)
    assert STATIC_DELETED not in zebra_log(r1)[since:], (
        "%s: LDP's delete of mpw2, a name it never got, deleted the static "
        "pseudowire" % r1.name
    )
    state_ok(r1, state)

    md(r1, 'delete pseudowire "mpw2"')
    configure(
        r1, "no l2vpn CUST type vpls", "no mpls ldp", "no debug zebra pseudowires"
    )
    del state["pw"]["mpw2"]
    state_ok(r1, state)


def mpls_tree(**lists):
    "An edit's data below /frr-router:router/mpls."
    return {"frr-router:mpls": lists}


def test_static_lsp_has_a_nexthop(r1):
    """mgmtd refuses a static LSP without a nexthop: one created so, and one
    left so by the removal of its last nexthop."""
    state = current()
    md(r1, "static-lsp 150 next-hop 192.0.2.2 out-label 250")
    state["lsp"][150] = {"192.0.2.2": "250"}
    state_ok(r1, state)

    native_edit_refused(
        r1,
        "merge",
        MPLS,
        mpls_tree(**{"static-lsp": [{"in-label": 151}]}),
        "Too few",
        [MPLS],
    )
    native_edit_refused(
        r1,
        "remove",
        "%s/static-lsp[in-label='150']/next-hop[address='192.0.2.2']" % MPLS,
        None,
        "Too few",
        [MPLS],
    )
    state_ok(r1, state)

    md(r1, "delete static-lsp 150")
    del state["lsp"][150]
    state_ok(r1, state)


# an address with a zone
ZONED = "fe80::1%2"


def test_addresses_have_no_zone(r1):
    "mgmtd refuses a zoned nexthop of a static LSP and a zoned pseudowire neighbor."
    state = current()
    native_edit_refused(
        r1,
        "merge",
        MPLS,
        mpls_tree(
            **{
                "static-lsp": [
                    {
                        "in-label": 152,
                        "next-hop": [{"address": ZONED, "out-label": 252}],
                    }
                ]
            }
        ),
        ZONED,
        [MPLS],
    )
    native_edit_refused(
        r1,
        "merge",
        MPLS,
        mpls_tree(pseudowire=[{"interface": "mpw0", "neighbor": ZONED}]),
        ZONED,
        [MPLS],
    )
    state_ok(r1, state)


def test_pseudowire_name_fits_an_interface(r1):
    """mgmtd refuses a pseudowire name of fifteen characters and sixteen
    bytes, one with a character the kernel refuses in an interface name,
    and "..". A name of fifteen bytes of the characters a name may have is
    taken."""
    state = current()
    for name in ("mpw-abcdefghi\u00e9x", "mpw/3", "mpw:3", ".."):
        native_edit_refused(
            r1,
            "merge",
            MPLS,
            mpls_tree(pseudowire=[{"interface": name}]),
            "Unsatisfied pattern",
            [MPLS],
        )
    state_ok(r1, state)

    name = "pw_A-9.x+y@z=,1"
    native_edit_ok(r1, "merge", MPLS, mpls_tree(pseudowire=[{"interface": name}]))
    state["pw"][name] = pw()
    state_ok(r1, state)

    md(r1, 'delete pseudowire "%s"' % name)
    del state["pw"][name]
    state_ok(r1, state)


def restart_mgmtd_with(router, state):
    """mgmtd restarts alone with a frr.conf of the interface lines and a
    YANG section whose frr-router holds state. Its first configuration of
    zebra replaces the entries zebra holds."""
    mpls = mpls_data(state)
    data = {"frr-router:router": {"mpls": mpls}} if mpls else {}
    conf = BASE
    if data:
        conf += "yang-config json\n" + json.dumps(data, indent=2) + "\n"
    write_daemon_file(router, FRR_CONF, conf)
    router.net.killRouterDaemons(["mgmtd"])
    error = router.net.startRouterDaemons(["mgmtd"])
    assert error == "", error
    config_loads_ok(router)


# every list with entries and both blocks set, none of them START's
SET_ALL = {
    "lsp": {
        200: {"192.0.2.5": "300", "2001:db8::5": "implicit-null"},
        201: {"192.0.2.6": "explicit-null"},
    },
    "fec": {"10.2.1.0/24": "500", "2001:db8:6::/64": "explicit-null"},
    "global": (19000, 19999),
    "dynamic": (8000, 8999),
    "pw": {
        "mpw0": pw((1300, 2300), "2001:db8::6", True),
        "mpw1": pw((1301, 2301), "192.0.2.7", False),
    },
}


def set_state(router, state):
    "Configure state in place of what zebra holds, in one commit."
    native_edit_ok(router, "replace", MPLS, {"frr-router:mpls": mpls_data(state)})
    state_ok(router, state)


def test_restart_mgmtd_drops_entries(r1):
    """zebra holds entries in every list and both blocks. mgmtd restarts
    with a file that has none of them: zebra holds none and the default
    blocks."""
    set_state(r1, SET_ALL)
    restart_mgmtd_with(r1, EMPTY)
    state_ok(r1, EMPTY)


def test_restart_mgmtd_sets_entries(r1):
    """zebra holds nothing. mgmtd restarts with a file that has entries in
    every list and both blocks: zebra holds the file's."""
    restart_mgmtd_with(r1, SET_ALL)
    state_ok(r1, SET_ALL)


def test_restart_mgmtd_changes_entries(r1):
    """zebra holds the entries of the file before. mgmtd restarts with a
    file that changes, drops and adds entries of every list and changes both
    blocks: zebra holds the new file's."""
    changed = {
        "lsp": {
            200: {"192.0.2.5": "301"},
            202: {"2001:db8::7": "302"},
        },
        "fec": {"10.2.1.0/24": "implicit-null", "10.2.2.0/24": "501"},
        "global": (20000, 20999),
        "dynamic": (9000, 9999),
        "pw": {
            "mpw0": pw((1400, 2400), "192.0.2.8", False),
            "mpw2": pw(None, "192.0.2.9", True),
        },
    }
    restart_mgmtd_with(r1, changed)
    state_ok(r1, changed)


@retry(retry_timeout=30)
def zebra_exited(proc):
    return None if not proc.running() else "zebra runs"


def test_shutdown_hands_no_name_over(r1):
    """LDP holds mpw2 and a static mpw2 waits for the name. zebra shuts
    down: LDP's session goes with it, and the static pseudowire does not
    take the name on the way out."""
    state = current()
    if "mpw2" in state["pw"]:
        md(r1, 'delete pseudowire "mpw2"')
        del state["pw"]["mpw2"]
        state_ok(r1, state)
    configure(r1, "debug zebra pseudowires")
    ldp_member(r1, True)
    md(r1, *PW2)
    state["pw"]["mpw2"] = pw((1200, 2200), "192.0.2.4")
    state_ok(r1, state, ldp_names=("mpw2",))

    since = len(zebra_log(r1))
    zebra = dict(r1.net.listDaemons())["zebra"]
    zebra.signal(signal.SIGTERM)
    assert zebra_exited(zebra) is None, "%s: zebra did not exit" % r1.name
    log = zebra_log(r1)[since:]
    assert "Terminating on signal" in log, "%s: zebra did not shut down" % r1.name
    assert "adding pseudowire mpw2 protocol static" not in log, (
        "%s: the waiting static mpw2 took the name while zebra shut down" % r1.name
    )

    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "starting zebra: %s" % error


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
