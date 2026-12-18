#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
zebra's static MPLS configuration held by mgmtd under
/frr-zebra:zebra/mpls: static LSPs, FEC to label bindings, the global and
the dynamic label block, and static pseudowires.

Each list and block is created, changed and deleted, and every state is
checked three times: in mgmtd's running datastore, in the running
configuration, and in zebra's own state:

- a static LSP by its nexthops in "show mpls table json",
- a FEC binding by its label in "show mpls fec",
- the global label block by "show mpls status",
- the dynamic label block by "show debugging label-table json",
- a static pseudowire by "show mpls pseudowires detail json".

frr.conf sets one entry of each at the start. A mgmtd restarted alone with
a changed frr.conf replaces zebra's entries: an entry the file no longer
has goes, a changed one takes the file's values, a new one comes.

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
from lib.mgmt_edit import (
    _config,
    config,
    config_loads_ok,
    datastore,
    native_edit_ok,
    native_edit_refused,
    rejections,
)
from lib.topogen import Topogen
from lib.topotest import write_daemon_file
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.mgmtd, pytest.mark.ldpd]

MPLS = "/frr-zebra:zebra/mpls"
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
    "What mgmtd's running datastore holds under /frr-zebra:zebra/mpls."
    data = datastore(router, "running", MPLS).get("frr-zebra:mpls", {})
    got = copy(EMPTY)
    for lsp in data.get("static-lsp", []):
        got["lsp"][int(lsp["in-label"])] = {
            nh["address"]: label_text(nh["out-label"]) for nh in lsp.get("nexthop", [])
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
        labels = entry.get("labels")
        got["pw"][entry["name"]] = pw(
            (int(labels["local"]), int(labels["remote"])) if labels else None,
            entry.get("neighbor"),
            entry.get("control-word", True),
        )
    return got


def running_lines(router):
    "The lines of the running configuration, indentation kept."
    return [
        line.rstrip()
        for line in router.vtysh_cmd("show running-config").splitlines()
        if line.strip()
    ]


def config_state(lines):
    "The state the configuration lines give."
    got = copy(EMPTY)
    current = None
    for line in lines:
        words = line.split()
        if current is not None:
            if line == "exit":
                current = None
            elif words[:3] == ["mpls", "label", "local"]:
                current["labels"] = (int(words[3]), int(words[5]))
            elif words[0] == "neighbor":
                current["neighbor"] = words[1]
            elif words[0] == "control-word":
                current["cword"] = words[1] == "include"
            else:
                current.setdefault("other", []).append(line)
            continue
        if words[0] == "pseudowire":
            current = got["pw"].setdefault(words[1], pw())
        elif words[:2] == ["mpls", "lsp"]:
            got["lsp"].setdefault(int(words[2]), {})[words[3]] = words[4]
        elif words[:3] == ["mpls", "label", "bind"]:
            got["fec"][words[3]] = words[4]
        elif words[:3] == ["mpls", "label", "global-block"]:
            got["global"] = (int(words[3]), int(words[4]))
        elif words[:3] == ["mpls", "label", "dynamic-block"]:
            got["dynamic"] = (int(words[3]), int(words[4]))
    return got


def config_lines(state):
    "The configuration lines of state."
    lines = []
    for label in sorted(state["lsp"]):
        for nexthop, out in sorted(state["lsp"][label].items()):
            lines.append("mpls lsp %d %s %s" % (label, nexthop, out))
    for prefix, label in sorted(state["fec"].items()):
        lines.append("mpls label bind %s %s" % (prefix, label))
    if state["global"]:
        lines.append("mpls label global-block %d %d" % state["global"])
    if state["dynamic"]:
        lines.append("mpls label dynamic-block %d %d" % state["dynamic"])
    for name, entry in sorted(state["pw"].items()):
        lines.append("pseudowire %s" % name)
        if entry["labels"]:
            lines.append(" mpls label local %d remote %d" % entry["labels"])
        if entry["neighbor"]:
            lines.append(" neighbor %s" % entry["neighbor"])
        if not entry["cword"]:
            lines.append(" control-word exclude")
        lines.append("exit")
    return lines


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
    """mgmtd's running datastore, the running configuration and zebra hold
    state. zebra holds the pseudowires of ldp_names as LDP's."""
    wrong = []
    compare("datastore", datastore_state(router), state, wrong)
    compare("running config", config_state(running_lines(router)), state, wrong)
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
    config(router, "configure terminal\n%s\nend\n" % "\n".join(lines))


def refused(router, line, why):
    """mgmtd refuses line with why in its answer, and nothing changes."""
    before = current()
    status, out = _config(router, "configure terminal\n%s\nend\n" % line)
    assert (
        status == 0 and rejections(out) and why in out
    ), "%s: %s taken or refused for another reason, vtysh exit %s\n%s" % (
        router.name,
        line,
        status,
        out,
    )
    state_ok(router, before)


def test_start(r1):
    "frr.conf's entries hold at the start."
    state_ok(r1, START)


def test_static_lsp(r1):
    """Static LSPs: a nexthop added, its out-label changed, both kinds of
    null labels, one nexthop deleted, an LSP deleted, and the last nexthop
    deleted takes the LSP with it."""
    state = current()
    configure(r1, "mpls lsp 100 2001:db8::2 implicit-null")
    state["lsp"][100]["2001:db8::2"] = "implicit-null"
    state_ok(r1, state)

    configure(r1, "mpls lsp 100 192.0.2.2 201")
    state["lsp"][100]["192.0.2.2"] = "201"
    state_ok(r1, state)

    configure(
        r1,
        "mpls lsp 101 192.0.2.3 explicit-null",
        "mpls lsp 102 2001:db8::3 explicit-null",
    )
    state["lsp"][101] = {"192.0.2.3": "explicit-null"}
    state["lsp"][102] = {"2001:db8::3": "explicit-null"}
    state_ok(r1, state)

    configure(r1, "no mpls lsp 100 192.0.2.2")
    del state["lsp"][100]["192.0.2.2"]
    state_ok(r1, state)

    configure(r1, "no mpls lsp 101")
    del state["lsp"][101]
    state_ok(r1, state)

    configure(r1, "no mpls lsp 100 2001:db8::2 implicit-null")
    del state["lsp"][100]
    state_ok(r1, state)


def test_fec_binding(r1):
    """FEC bindings: one added per family, a label changed, explicit-null,
    a prefix with host bits stored as its network, a label two prefixes
    would share refused, and deletes with and without the label."""
    state = current()
    configure(r1, "mpls label bind 2001:db8:5::/64 implicit-null")
    state["fec"]["2001:db8:5::/64"] = "implicit-null"
    state_ok(r1, state)

    configure(r1, "mpls label bind 10.1.1.0/24 301")
    state["fec"]["10.1.1.0/24"] = "301"
    state_ok(r1, state)

    configure(r1, "mpls label bind 10.1.2.0/24 explicit-null")
    state["fec"]["10.1.2.0/24"] = "explicit-null"
    state_ok(r1, state)

    configure(r1, "mpls label bind 10.1.4.1/24 400")
    state["fec"]["10.1.4.0/24"] = "400"
    state_ok(r1, state)

    refused(r1, "mpls label bind 10.1.3.0/24 301", "bound to another prefix")

    configure(r1, "no mpls label bind 10.1.2.0/24")
    del state["fec"]["10.1.2.0/24"]
    state_ok(r1, state)

    configure(r1, "no mpls label bind 10.1.4.0/24 400")
    del state["fec"]["10.1.4.0/24"]
    state_ok(r1, state)


def test_global_label_block(r1):
    """The global label block: changed, deleted (zebra back at the
    default), set to the default (the same as not set), set again, and an
    end below the start refused."""
    state = current()
    configure(r1, "mpls label global-block 18000 18999")
    state["global"] = (18000, 18999)
    state_ok(r1, state)

    configure(r1, "no mpls label global-block")
    state["global"] = None
    state_ok(r1, state)

    configure(r1, "mpls label global-block %d %d" % GLOBAL_DEFAULT)
    state_ok(r1, state)

    configure(r1, "mpls label global-block 17000 17999")
    state["global"] = (17000, 17999)
    state_ok(r1, state)

    refused(r1, "mpls label global-block 18000 17000", "below its start")


def test_dynamic_label_block(r1):
    """The dynamic label block: changed, set to the full range (the same as
    not set), set again, deleted, set again, and an end below the start
    refused."""
    state = current()
    configure(r1, "mpls label dynamic-block 6000 6999")
    state["dynamic"] = (6000, 6999)
    state_ok(r1, state)

    configure(r1, "mpls label dynamic-block %d %d" % DYNAMIC_DEFAULT)
    state["dynamic"] = None
    state_ok(r1, state)

    configure(r1, "mpls label dynamic-block 7000 7999")
    state["dynamic"] = (7000, 7999)
    state_ok(r1, state)

    configure(r1, "no mpls label dynamic-block")
    state["dynamic"] = None
    state_ok(r1, state)

    configure(r1, "mpls label dynamic-block 5000 5999")
    state["dynamic"] = (5000, 5999)
    state_ok(r1, state)

    refused(r1, "mpls label dynamic-block 7000 6000", "below its start")


def pw_lines(name, *lines):
    return ["pseudowire %s" % name] + list(lines) + ["exit"]


def test_pseudowire(r1):
    """Static pseudowires: one created without anything, its labels and
    neighbor set and changed in both families, the control word excluded,
    included and unset, labels and neighbor deleted, the pseudowire
    deleted."""
    state = current()
    configure(r1, *pw_lines("mpw1"))
    state["pw"]["mpw1"] = pw()
    state_ok(r1, state)

    configure(
        r1,
        *pw_lines("mpw1", "mpls label local 1100 remote 2100", "neighbor 2001:db8::2")
    )
    state["pw"]["mpw1"] = pw((1100, 2100), "2001:db8::2")
    state_ok(r1, state)

    configure(
        r1, *pw_lines("mpw1", "mpls label local 1101 remote 2101", "neighbor 192.0.2.3")
    )
    state["pw"]["mpw1"] = pw((1101, 2101), "192.0.2.3")
    state_ok(r1, state)

    configure(r1, *pw_lines("mpw1", "control-word exclude"))
    state["pw"]["mpw1"]["cword"] = False
    state_ok(r1, state)

    configure(r1, *pw_lines("mpw1", "control-word include"))
    state["pw"]["mpw1"]["cword"] = True
    state_ok(r1, state)

    configure(r1, *pw_lines("mpw1", "control-word exclude"))
    state["pw"]["mpw1"]["cword"] = False
    state_ok(r1, state)

    configure(r1, *pw_lines("mpw1", "no control-word"))
    state["pw"]["mpw1"]["cword"] = True
    state_ok(r1, state)

    configure(
        r1,
        *pw_lines(
            "mpw1", "no mpls label local 1101 remote 2101", "no neighbor 192.0.2.3"
        )
    )
    state["pw"]["mpw1"] = pw()
    state_ok(r1, state)

    configure(r1, "no pseudowire mpw1")
    del state["pw"]["mpw1"]
    state_ok(r1, state)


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

    configure(
        r1, *pw_lines("mpw2", "mpls label local 1200 remote 2200", "neighbor 192.0.2.4")
    )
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

    configure(
        r1,
        "no pseudowire mpw2",
        "no l2vpn CUST type vpls",
        "no mpls ldp",
        "no debug zebra pseudowires",
    )
    del state["pw"]["mpw2"]
    state_ok(r1, state)


def mpls_tree(**lists):
    "An edit's data below /frr-zebra:zebra/mpls."
    return {"frr-zebra:mpls": lists}


def test_static_lsp_has_a_nexthop(r1):
    """mgmtd refuses a static LSP without a nexthop: one created so, and one
    left so by the removal of its last nexthop."""
    state = current()
    configure(r1, "mpls lsp 150 192.0.2.2 250")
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
        "%s/static-lsp[in-label='150']/nexthop[address='192.0.2.2']" % MPLS,
        None,
        "Too few",
        [MPLS],
    )
    state_ok(r1, state)

    configure(r1, "no mpls lsp 150")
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
                        "nexthop": [{"address": ZONED, "out-label": 252}],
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
        mpls_tree(pseudowire=[{"name": "mpw0", "neighbor": ZONED}]),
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
            mpls_tree(pseudowire=[{"name": name}]),
            "Unsatisfied pattern",
            [MPLS],
        )
    state_ok(r1, state)

    name = "pw_A-9.x+y@z=,1"
    native_edit_ok(r1, "merge", MPLS, mpls_tree(pseudowire=[{"name": name}]))
    state["pw"][name] = pw()
    state_ok(r1, state)

    configure(r1, "no pseudowire %s" % name)
    del state["pw"][name]
    state_ok(r1, state)


def restart_mgmtd_with(router, state):
    """mgmtd restarts alone with a frr.conf of the interface lines and
    state's lines. Its first configuration of zebra replaces the entries
    zebra holds."""
    conf = BASE + "\n".join(config_lines(state)) + "\n"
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
    "Configure state through vtysh over what zebra holds."
    lines = ["no mpls lsp %d" % label for label in _state["lsp"]]
    lines += ["no mpls label bind %s" % prefix for prefix in _state["fec"]]
    lines += ["no mpls label global-block", "no mpls label dynamic-block"]
    lines += ["no pseudowire %s" % name for name in _state["pw"]]
    configure(router, *(lines + config_lines(state)))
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
        configure(r1, "no pseudowire mpw2")
        del state["pw"]["mpw2"]
        state_ok(r1, state)
    configure(r1, "debug zebra pseudowires")
    ldp_member(r1, True)
    configure(
        r1, *pw_lines("mpw2", "mpls label local 1200 remote 2200", "neighbor 192.0.2.4")
    )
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
