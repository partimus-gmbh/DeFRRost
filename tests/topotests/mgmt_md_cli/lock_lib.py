# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tests of who may write mgmtd's datastores when share: r1 runs
zebra and staticd, frr-services is model-driven (the MD-CLI's engine),
frr-staticd is not (the legacy CLI's). staticd keeps a commit before its
validation at `mgmt backend test hold-validate` until `mgmt backend test
release-validate` (lib/mgmt_be_client.c): a commit then holds mgmtd's
datastores as long as the test wants.
"""

import base64
import copy
import json
import os
import subprocess

from lib import topotest
from lib.fe_session import NativeSession, transactions
from lib.md_cli import md_ok
from lib.mgmt_apply_order import apply_state, hook, wait
from lib.mgmt_edit import datastore
from lib.static_sids import SID_LINE, has_sid, sid_header, sid_text
from lib.topolog import logger

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
ROUTING = "/frr-routing:routing"
# the static SID of r1/frr.conf
BASE = "fcbb:bbbb:1:fe00::/64"

HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"

# mgmtd's answer to an MD-CLI change while another session or a commit
# holds the candidate (mgmtd/mgmt_mdcli.c)
CANDIDATE_HELD = "holds the candidate"

# A shell loop for a terminal step: wait until mgmtd has no transaction.
WAIT_NO_TXN = (
    "for i in $(seq 120); do vtysh -d mgmtd -c 'show mgmt transaction all'"
    " | grep -q 'Total: 0' && echo ended && break; sleep 0.5; done"
)

# A terminal step: staticd validates the commit it keeps, the commit ends.
RELEASE_AND_END = "vtysh -d staticd -c '%s'; %s" % (RELEASE_VALIDATE, WAIT_NO_TXN)


def vpls(name):
    """The MD-CLI line that adds the bridge domain name: an edit, which
    stays at the root, where quit-config works. A path line that ends at a
    list entry moves into the entry."""
    data = {"frr-services:services": {"vpls": [{"name": name}]}}
    return "edit merge /frr-services:services " + json.dumps(
        data, separators=(",", ":")
    )


def services_data(*names):
    "frr-services with the bridge domains names, as JSON data."
    return {MODULE: {"vpls": [{"name": n} for n in names]}}


def names(node, name="running"):
    "The bridge domain names of datastore name, sorted."
    data = datastore(node, name, ROOT).get(MODULE, {})
    return sorted(e["name"] for e in data.get("vpls", []))


def names_in(text):
    "The bridge domain names in the JSON of a contents() step, sorted."
    data = json.loads(text) if text.strip() not in ("", "(null)") else {}
    return sorted(e["name"] for e in data.get(MODULE, {}).get("vpls", []))


def contents(name, xpath=ROOT):
    "A terminal step: the configuration below xpath in datastore name, as JSON."
    return {
        "shell": "vtysh -c 'show mgmt datastore-contents %s xpath %s json'"
        % (name, xpath)
    }


def routing(node, name="running"):
    "The routing tree of datastore name, as JSON text."
    return json.dumps(datastore(node, name, ROUTING))


def sids_steps(prefixes):
    """Terminal steps of a legacy session that add the static SIDs prefixes,
    from the top of the configuration back to it."""
    lines = sid_header() + [SID_LINE % prefix for prefix in prefixes]
    return [{"send": line} for line in lines + ["exit", "exit", "exit"]]


def sid_steps(prefix):
    "Terminal steps of a legacy session that add the static SID prefix."
    return sids_steps([prefix])


def _sids(proto):
    "The list of static SIDs of staticd's protocol entry proto."
    return proto["frr-staticd:staticd"]["segment-routing"]["srv6"]["static-sids"]["sid"]


def _base_tree(node):
    "The routing tree of running, the protocol entry of staticd and its base SID."
    tree = datastore(node, "running", ROUTING)
    proto = tree["frr-routing:routing"]["control-plane-protocols"][
        "control-plane-protocol"
    ][0]
    base = [s for s in _sids(proto) if s["sid"] == BASE]
    assert base, "no SID %s in running: %s" % (BASE, tree)
    return tree, proto, base[0]


def sid_data(node, prefix):
    """The routing tree of running with only the static SID prefix, as JSON
    data: a merge of it adds that SID, which concerns staticd only."""
    tree, proto, base = _base_tree(node)
    entry = copy.deepcopy(base)
    entry["sid"] = prefix
    _sids(proto)[:] = [entry]
    return tree


def refused_sid_data(node):
    """The routing tree of running with the base SID given a path to an IPv4
    next hop, as JSON data: staticd refuses a merge of it in its validation
    (the next hop of a SID's path is an IPv6 address)."""
    tree, proto, base = _base_tree(node)
    entry = copy.deepcopy(base)
    entry["behavior"] = "uA"
    entry["paths"] = [{"path-index": 1, "interface": "lo", "next-hop": "10.10.10.1"}]
    _sids(proto)[:] = [entry]
    return tree


def merged(*trees):
    "One JSON data tree of the top-level members of trees."
    data = {}
    for tree in trees:
        data.update(copy.deepcopy(tree))
    return data


def sid_xpath(node, prefix):
    "The xpath of the static SID prefix, as sid_data() writes it."
    _, proto, _ = _base_tree(node)
    return (
        "%s/control-plane-protocols/control-plane-protocol"
        "[type='%s'][name='%s'][vrf='%s']/frr-staticd:staticd"
        "/segment-routing/srv6/static-sids/sid[sid='%s']"
        % (ROUTING, proto["type"], proto["name"], proto["vrf"], prefix)
    )


def validation_held(node):
    "A check for wait(): staticd keeps a CFG_REQ (None), else why not."
    state = apply_state(node, "staticd")
    return None if state.get("validateHeld") else "staticd keeps none: %s" % state


def hold_validation(node):
    "staticd keeps the next commit before its validation."
    hook(node, "staticd", HOLD_VALIDATE)


def release_validation(node):
    "staticd validates what it keeps, and keeps nothing more. For a finally block."
    node.net.cmd_status("vtysh -d staticd -c '%s'" % RELEASE_VALIDATE, warn=False)


def no_transaction(node):
    "A check for wait(): mgmtd has no transaction (None), else how many."
    count = transactions(node)
    return None if count == 0 else "%d transactions" % count


def reset(node, prefixes=()):
    """Take the test's changes away: the static SIDs prefixes from running,
    the legacy candidate back to running by an abort, frr-services empty
    in both datastores."""
    for prefix in prefixes:
        node.vtysh_cmd("configure terminal\n" + sid_text(prefix, no=True))
    wait(lambda: no_transaction(node), "a transaction outlived the test")
    session = NativeSession(node, "reset")
    try:
        for name in ("candidate", "running"):
            session.ok(session.lock(name, "legacy"), "lock", "lock %s" % name)
        session.ok(session.commit("abort"), "commit", "abort the legacy candidate")
        session.close()
    finally:
        session.stop()
    md_ok(node, ["edit-config global", "discard", "quit-config"])
    if names(node):
        md_ok(
            node,
            [
                "edit-config exclusive",
                "delete /configure services",
                "commit",
                "quit-config",
            ],
        )
    assert names(node) == [] and names(node, "candidate") == []
    assert routing(node, "candidate") == routing(node)
    for prefix in prefixes:
        _, result = topotest.run_and_expect(
            lambda p=prefix: has_sid(node, p), False, count=30, wait=1
        )
        assert result is False, "%s: SID %s still there" % (node.name, prefix)


def write_file(node, name, text):
    "A file of the router's log directory with text: its path."
    path = os.path.join(node.gearlogdir, name)
    with open(path, "w", encoding="utf-8") as out:
        out.write(text)
    return path


# mgmtd's TCP vty (lib/libfrr.h)
PORT = 2623

# A terminal on mgmtd's TCP vty, driven over its stdin: one JSON object a
# line ({"send": text} or {"close": true}), one JSON string a line back,
# what the vty wrote in answer.
TERMINAL = (
    """
import json, select, socket, sys, time

s = socket.create_connection(("127.0.0.1", %d))


def drain(seconds):
    out = b""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if select.select([s], [], [], 0.2)[0]:
            data = s.recv(65536)
            if not data:
                break
            out += data
    return out.decode(errors="replace")


print(json.dumps(drain(1.0)), flush=True)
for line in sys.stdin:
    step = json.loads(line)
    if step.get("close"):
        s.close()
        print(json.dumps(""), flush=True)
        break
    s.sendall(step["send"].encode())
    print(json.dumps(drain(step.get("wait", 1.5))), flush=True)
"""
    % PORT
)


class Terminal:
    "A terminal session on node's mgmtd TCP vty."

    def __init__(self, node):
        self.script = topotest.get_file(TERMINAL)
        self.proc = node.net.popen(
            ["python3", self.script],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.banner = self._answer()

    def _answer(self):
        line = self.proc.stdout.readline()
        assert line, "the terminal ended: %s" % self.proc.stderr.read()
        text = json.loads(line)
        logger.info("terminal:\n%s", text)
        return text

    def send(self, text, wait=1.5):
        self.proc.stdin.write(json.dumps({"send": text, "wait": wait}) + "\n")
        self.proc.stdin.flush()
        return self._answer()

    def md(self, *lines, wait=1.5):
        "MD-CLI lines in one write, each as vtysh sends it to mgmtd."
        return self.send("".join(mdcli_exec(line) + "\n" for line in lines), wait)

    def close(self):
        if self.proc.poll() is None:
            try:
                self.proc.stdin.write(json.dumps({"close": True}) + "\n")
                self.proc.stdin.flush()
                self.proc.communicate(timeout=10)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                self.proc.kill()
                self.proc.communicate()
        if os.path.exists(self.script):
            os.unlink(self.script)


def mdcli_exec(line):
    "The hidden command that runs an MD-CLI line in mgmtd (mgmtd/mgmt_mdcli.c)."
    return "XFRR_mdcli exec x" + base64.b64encode(line.encode()).decode("ascii")
