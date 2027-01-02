#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Module ownership: every YANG module belongs to one CLI engine, the MD-CLI
for a model-driven module, the legacy CLI for every other one. A commit
takes the locks of its engine only and commits only the modules its engine
owns, from the one shared candidate.

frr-services is model-driven, frr-staticd is not. Each test leaves one
engine's edits uncommitted in the candidate, or holds its locks, while the
other engine commits:

- a legacy command next to a global MD-CLI session with an edit not
  committed: the SID is applied, the MD-CLI edit stays in the candidate
  and does not reach running;
- a legacy command that a backend refuses next to such a session: the
  legacy part of the candidate goes back to running, the MD-CLI edit stays;
- a legacy command next to an exclusive MD-CLI session: it is applied, the
  exclusive session's edit is not; a file loaded with vtysh -f meanwhile
  waits for the session and names it, and is applied once it left;
- a global MD-CLI edit while another session's commit waits for zebra:
  the edit is refused or survives the commit, it is never lost;
- a frontend's implicit legacy commit refused because an MD-CLI commit
  holds the datastores: its SID leaves the candidate, a later legacy
  commit does not take it along;
- a legacy file load by vtysh -f whose commit zebra refuses: its SIDs are
  in neither datastore, a later legacy commit does not take them along;
- a legacy command refused in the middle of its edits (a SID with a VRF
  name libyang refuses), on a terminal and after a valid line of a file:
  none of its edits stays in the candidate, the file is refused whole.
"""

import json
import os
import re
import sys

import pytest
from lib import topotest
from lib.md_cli import md_ok, terminal
from lib.mgmt_edit import datastore, rejections
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.static_sids import SID_LINE, has_sid, sid_header, sid_lines, sid_text

INTERFACES = "/frr-interface:lib"
# a legacy command zebra refuses in its validation: a multicast address
REFUSED = ["interface lo", "ip address 224.0.0.5/32", "exit"]
REFUSAL = "invalid address 224.0.0.5/32"

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
ROUTING = "/frr-routing:routing"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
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


def vpls(name):
    """The MD-CLI line that adds the bridge domain name: an edit, which
    stays at the root, where quit-config works. A path line that ends at a
    list entry moves into the entry."""
    data = {"frr-services:services": {"vpls": [{"name": name}]}}
    return "edit merge /frr-services:services " + json.dumps(
        data, separators=(",", ":")
    )


def contents(name, xpath):
    "A shell step: the configuration below xpath in datastore name, as JSON."
    return {
        "shell": "vtysh -c 'show mgmt datastore-contents %s xpath %s json'"
        % (name, xpath)
    }


def legacy(lines):
    "A shell step: lines in the legacy configuration mode of a vtysh -c run."
    args = " ".join("-c '%s'" % line for line in ["configure terminal"] + lines)
    return {"shell": "vtysh " + args}


def bridge_domains(text):
    "The names of the bridge domains in the JSON of a contents() step."
    data = json.loads(text)
    return [e["name"] for e in data.get(MODULE, {}).get("vpls", [])]


def expect_sid(node, prefix, present=True):
    _, result = topotest.run_and_expect(
        lambda: has_sid(node, prefix), present, count=30, wait=1
    )
    assert result == present, "%s: SID %s %s" % (
        node.name,
        prefix,
        "missing" if present else "still there",
    )


def no_sid(node, prefix):
    "Remove the static SID prefix."
    node.vtysh_cmd("configure terminal\n" + sid_text(prefix, no=True))
    expect_sid(node, prefix, False)


def services(node, name="running"):
    return datastore(node, name, ROOT).get(MODULE, {})


def wait_for(fn, what):
    "Poll fn until it is true."
    _, result = topotest.run_and_expect(fn, True, count=60, wait=0.5)
    assert result, "timed out waiting for " + what


def mgmtd_cmd(node, cmd):
    "A vtysh command to mgmtd alone: zebra may be stopped."
    return node.cmd("vtysh -d mgmtd -c '%s'" % cmd)


def commit_in_progress(node):
    "A configuration transaction holds the datastores."
    out = mgmtd_cmd(node, "show mgmt datastore running")
    return re.search(r"Txn-ID: [1-9]", out) is not None


def background(node, cmd, out):
    "Run cmd in node in the background, its output and exit status in out."
    node.cmd_raises(
        "rm -f %s; setsid sh -c '%s > %s 2>&1; echo rc=$? >> %s' < /dev/null"
        " > /dev/null 2>&1 &" % (out, cmd, out, out)
    )


def finished(node, out):
    return "rc=" in node.cmd("cat %s 2>/dev/null" % out)


def zebra(node, signal):
    "Send signal to node's zebra, held by the lock on its pidfile."
    assert node.signal_locked_pidfile(
        "/var/run/frr/zebra.pid", signal
    ), "zebra does not run"


def md_commit_cmd(mode, name):
    "A vtysh -c run, to mgmtd alone, that commits the bridge domain name in an MD-CLI mode."
    line = vpls(name).replace('"', '\\"')
    return (
        'vtysh -d mgmtd -c /!md-cli -c "edit-config %s" -c "%s"'
        " -c commit -c quit-config" % (mode, line)
    )


# A shell loop that waits until a configuration transaction holds the
# datastores, for the shell steps of a terminal.
WAIT_COMMIT = (
    "for i in $(seq 120); do vtysh -d mgmtd -c 'show mgmt datastore running'"
    " | grep -q 'Txn-ID: [1-9]' && echo holding && break; sleep 0.5; done"
)


def md_commit_waiting(node, name, out):
    """Stop zebra, start an MD-CLI commit of the bridge domain name in the background and
    wait until it holds the datastores: it waits for zebra's reply."""
    zebra(node, "STOP")
    background(node, md_commit_cmd("exclusive", name), out)
    wait_for(lambda: commit_in_progress(node), "the MD-CLI commit")


# A frontend session (lib/fe_client.py): it takes the locks of the legacy
# CLI, stages data at an xpath into the candidate, writes "staged" to a
# file, waits for a second file and sends an implicit commit (the one of a
# single legacy command). It prints the reply codes and texts as JSON.
FE_COMMIT = r"""
import json, os, socket, struct, sys, time

sys.path.insert(0, sys.argv[1])
from lib import fe_client as fe

xpath, data, staged, go = sys.argv[2:6]
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/var/run/frr/mgmtd_fe.sock")
sess = fe.Session(sock)


def request(code, fixed, payload=b"", vsplit=0):
    hdr = struct.pack(fe.MSG_FMT_HDR, code, vsplit, sess.sess_id, sess.get_next_req_id())
    fe.send_msg(sock, fe.MGMT_MSG_MARKER_NATIVE, hdr + fixed + payload)
    raw, _ = fe.recv_msg(sock)
    hlen = struct.calcsize(fe.MSG_FMT_HDR)
    rcode = struct.unpack(fe.MSG_FMT_HDR, raw[:hlen])[0]
    text = raw[hlen + 8 :].split(b"\0")[0].decode(errors="replace")
    return [rcode, text]


out = {}
for ds in (fe.CANDIDATE_DS, fe.RUNNING_DS):
    out["lock-%d" % ds] = request(fe.MSG_CODE_LOCK, struct.pack("=BBB5x", ds, 1, 0))
x = xpath.encode() + b"\0"
out["edit"] = request(
    5, struct.pack("=BBBB4x", 2, 0, fe.CANDIDATE_DS, 2), x + open(data, "rb").read(), len(x)
)
open(staged, "w").write("staged")
while not os.path.exists(go):
    time.sleep(0.1)
out["commit"] = request(
    fe.MSG_CODE_COMMIT, struct.pack("=BBBBBB2x", fe.CANDIDATE_DS, fe.RUNNING_DS, 0, 1, 0, 1)
)
sess.close()
print(json.dumps(out))
"""


#
# tests
#


def test_legacy_commit_leaves_global_md_edits(tgen):
    """A legacy command commits the legacy modules only: the edit of a
    global MD-CLI session that is not committed stays in the candidate and
    does not reach running."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"send": vpls("T40")},
            legacy(sid_lines("fcbb:bbbb:1:fe70::/64")),
            contents("running", ROOT),
            contents("candidate", ROOT),
            {"send": "discard"},
            {"send": "quit-config"},
        ],
    )
    assert not rejections(res[3]), res[3]
    expect_sid(r1, "fcbb:bbbb:1:fe70::/64")
    assert "T40" not in bridge_domains(res[4]), (
        "a legacy commit took the MD-CLI edit: " + res[4]
    )
    assert "T40" in bridge_domains(res[5]), (
        "the MD-CLI edit left the candidate: " + res[5]
    )
    assert services(r1) == {}
    assert services(r1, "candidate") == {}
    no_sid(r1, "fcbb:bbbb:1:fe70::/64")


def test_refused_legacy_commit_keeps_md_edits(tgen):
    """A legacy command that zebra refuses (a multicast address on lo) puts
    the legacy modules of the candidate back
    to running, and leaves the edit of a global MD-CLI session alone."""
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"send": vpls("T41")},
            legacy(REFUSED),
            contents("candidate", ROOT),
            contents("running", INTERFACES),
            contents("candidate", INTERFACES),
            {"send": "discard"},
            {"send": "quit-config"},
        ],
    )
    assert REFUSAL in res[3], res[3]
    assert "T41" in bridge_domains(res[4]), (
        "a refused legacy commit dropped the MD-CLI edit: " + res[4]
    )
    assert json.loads(res[5]) == json.loads(
        res[6]
    ), "the refused legacy edit stayed in the candidate:\nrunning %s\ncandidate %s" % (
        res[5],
        res[6],
    )
    assert services(r1, "candidate") == {}


def holder_of(text, engine):
    "The session id that holds engine's lock in a show mgmt datastore output, None if free."
    for line in text.splitlines():
        found = re.search(r"Locked:\s+(\w+) Session-ID: (\d+) .*Engine: (\S+)", line)
        if found and found.group(3) == engine:
            return int(found.group(2)) if found.group(1) == "True" else None
    raise AssertionError("no lock of %s in:\n%s" % (engine, text))


# A shell step: the holders of the candidate's locks, as mgmtd shows them.
HOLDERS = {"shell": "vtysh -c 'show mgmt datastore candidate'"}


def test_exclusive_md_leaves_legacy_free(tgen):
    """An exclusive MD-CLI session holds the model-driven candidate only: a
    legacy command is applied meanwhile and does not take the session's
    edit along. A file loaded with vtysh -f meanwhile holds both engines for
    its load: it waits for the session, names it, and is applied once the
    session left."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises(
        "printf '%s' > /tmp/legacy.conf"
        % sid_text("fcbb:bbbb:1:fe71::/64").replace("\n", "\\n")
    )
    out = "/tmp/legacy-load.out"
    start = (
        "rm -f {0}; setsid sh -c 'timeout 120 vtysh -f /tmp/legacy.conf > {0} 2>&1;"
        " echo exit=$? >> {0}' < /dev/null > /dev/null 2>&1 &".format(out)
    )
    # until the load ended or printed why it waits, at most 60 s
    waiting = (
        "for i in $(seq 120); do grep -q exit= {0} && break;"
        " grep -q '^%' {0} && break; sleep 0.5; done; cat {0}".format(out)
    )
    ended = (
        "for i in $(seq 120); do grep -q exit= {0} && break; sleep 0.5; done;"
        " cat {0}".format(out)
    )
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config exclusive"},
            {"send": vpls("T42")},
            legacy(sid_lines("fcbb:bbbb:1:fe70::/64")),
            HOLDERS,
            {"shell": start},
            {"shell": waiting},
            contents("running", ROOT),
            {"send": "quit-config"},
            {"shell": ended},
        ],
    )
    assert "Exclusive mode" in res[1], res[1]
    assert not rejections(res[3]), res[3]
    expect_sid(r1, "fcbb:bbbb:1:fe70::/64")
    holder = holder_of(res[4], "md-cli")
    assert holder is not None, "the exclusive session holds no lock:\n" + res[4]
    assert "exit=" not in res[6], (
        "the file load did not wait for the exclusive session:\n" + res[6]
    )
    assert str(holder) in res[6], "the load does not name the holder %s:\n%s" % (
        holder,
        res[6],
    )
    assert "T42" not in bridge_domains(res[7]), res[7]
    assert "exit=0" in res[9], res[9]
    expect_sid(r1, "fcbb:bbbb:1:fe71::/64")
    assert services(r1) == {}
    assert services(r1, "candidate") == {}
    r1.cmd("rm -f %s /tmp/legacy.conf" % out)
    no_sid(r1, "fcbb:bbbb:1:fe70::/64")
    no_sid(r1, "fcbb:bbbb:1:fe71::/64")


def test_global_edit_during_commit(tgen):
    """A global MD-CLI session edits while another global session's commit
    waits for zebra: the edit is refused at once, as the commit holds the
    candidate, and is in neither datastore after the commit."""
    r1 = tgen.gears["r1"]
    out = "/tmp/md-commit.out"
    start = "rm -f {0}; setsid sh -c '{1} > {0} 2>&1; echo rc=$? >> {0}' < /dev/null > /dev/null 2>&1 &".format(
        out, md_commit_cmd("global", "T50").replace("'", "'\\''")
    )
    try:
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"signal": ["zebra", "STOP"], "shell": start},
                {"shell": WAIT_COMMIT},
                {"send": vpls("T51")},
                {"send": "quit-config"},
                {"signal": ["zebra", "CONT"]},
            ],
        )
    finally:
        zebra(r1, "CONT")
    assert "holding" in res[3], "no commit held the datastores: " + res[3]
    wait_for(lambda: finished(r1, out), "the MD-CLI commit to end")
    assert "rc=0" in r1.cmd("cat " + out), r1.cmd("cat " + out)
    assert "T50" in [e["name"] for e in services(r1).get("vpls", [])]
    candidate = [e["name"] for e in services(r1, "candidate").get("vpls", [])]
    assert "holds the candidate" in res[4], (
        "the edit during the commit was not refused at once:\n" + res[4]
    )
    assert "T51" not in candidate, candidate
    assert "T51" not in [e["name"] for e in services(r1).get("vpls", [])]

    md_ok(
        r1,
        [
            "edit-config exclusive",
            "delete /configure services",
            "commit",
            "quit-config",
        ],
    )
    assert services(r1) == {}
    assert services(r1, "candidate") == {}


def test_refused_implicit_commit_put_back(tgen):
    """A frontend stages a SID with the legacy CLI's locks and commits it
    implicitly while an MD-CLI commit holds the datastores: the commit is
    refused, the SID leaves the candidate, and a later legacy command
    commits its own SID only."""
    r1 = tgen.gears["r1"]
    refused, later = "fcbb:bbbb:1:fe77::/64", "fcbb:bbbb:1:fe78::/64"
    r1.vtysh_cmd("configure terminal\n" + sid_text(refused))
    expect_sid(r1, refused)
    routing = json.dumps(datastore(r1, "running", ROUTING))
    no_sid(r1, refused)

    data = topotest.get_file(routing)
    script = topotest.get_file(FE_COMMIT)
    staged, go, fe_out, md_out = (
        "/tmp/fe.staged",
        "/tmp/fe.go",
        "/tmp/fe.out",
        "/tmp/md-commit.out",
    )
    try:
        r1.cmd_raises("chmod 0644 %s %s; rm -f %s %s" % (data, script, staged, go))
        background(
            r1,
            "python3 %s %s %s %s %s %s"
            % (script, os.path.dirname(CWD), ROUTING, data, staged, go),
            fe_out,
        )
        wait_for(lambda: r1.cmd("cat %s 2>/dev/null" % staged) == "staged", "staging")
        try:
            md_commit_waiting(r1, "T53", md_out)
            r1.cmd_raises("touch " + go)
            wait_for(lambda: finished(r1, fe_out), "the frontend's commit")
        finally:
            zebra(r1, "CONT")
        wait_for(lambda: finished(r1, md_out), "the MD-CLI commit to end")
    finally:
        os.unlink(data)
        os.unlink(script)
    reply = r1.cmd("cat " + fe_out)
    logger.info("frontend:\n%s", reply)
    replies = json.loads(reply.splitlines()[0])
    assert replies["edit"][0] == 6, reply
    assert replies["commit"][0] == 0, "the implicit commit was not refused: " + reply

    for name in ("candidate", "running"):
        out = json.dumps(datastore(r1, name, ROUTING))
        assert refused not in out, "the refused SID is in %s: %s" % (name, out)
    r1.vtysh_cmd("configure terminal\n" + sid_text(later))
    expect_sid(r1, later)
    out = json.dumps(datastore(r1, "running", ROUTING))
    assert refused not in out, "a later legacy commit took the refused SID: " + out
    expect_sid(r1, refused, False)

    no_sid(r1, later)
    md_ok(
        r1,
        [
            "edit-config exclusive",
            "delete /configure services",
            "commit",
            "quit-config",
        ],
    )
    assert services(r1) == {}


def refused_load_gone(node, refused, later):
    """The SIDs of a refused file load are in neither datastore, a later
    legacy command commits its own SID only, staticd never gets them."""
    for name in ("candidate", "running"):
        out = json.dumps(datastore(node, name, ROUTING))
        for prefix in refused:
            assert prefix not in out, "the refused SID %s is in %s: %s" % (
                prefix,
                name,
                out,
            )
    node.vtysh_cmd("configure terminal\n" + sid_text(later))
    expect_sid(node, later)
    out = json.dumps(datastore(node, "running", ROUTING))
    for prefix in refused:
        assert prefix not in out, "a later legacy commit took %s: %s" % (prefix, out)
        expect_sid(node, prefix, False)
    no_sid(node, later)


def test_refused_file_load_put_back(tgen):
    """A legacy file load whose end-of-file commit zebra refuses (a
    multicast address on lo) leaves candidate, running and staticd as they
    were before the load."""
    r1 = tgen.gears["r1"]
    refused = ["fcbb:bbbb:1:fe81::/64", "fcbb:bbbb:1:fe82::/64"]
    text = "".join(sid_text(prefix) for prefix in refused)
    text += "\n".join(REFUSED) + "\n"
    r1.cmd_raises("printf '%s' > /tmp/refused.conf" % text.replace("\n", "\\n"))
    out = r1.cmd("timeout 60 vtysh -f /tmp/refused.conf 2>&1; echo exit=$?")
    logger.info("vtysh -f:\n%s", out)
    assert REFUSAL in out, out
    assert "exit=0" not in out, out
    refused_load_gone(r1, refused, "fcbb:bbbb:1:fe83::/64")


def malformed(prefix):
    """A SID line vtysh takes and libyang refuses at one of its later edits,
    the name of the VRF (longer than a VRF name may be)."""
    return (SID_LINE % prefix).replace("uN", "uDT4 vrf " + "v" * 37)


def test_refused_command_leaves_no_edits(tgen):
    """A legacy command whose edits fail after the first ones (the SID and
    its behavior are set, the name of its VRF is refused) leaves none of
    them in the candidate: on its own on a terminal, and after a valid line
    in a file, which is refused whole. A later legacy commit takes none of
    the refused SIDs."""
    r1 = tgen.gears["r1"]
    refused = ["fcbb:bbbb:1:fea1::/64", "fcbb:bbbb:1:fea2::/64"]
    valid = "fcbb:bbbb:1:fea4::/64"
    lines = sid_header() + [malformed(refused[0])]
    out = r1.cmd(
        "vtysh -c 'configure terminal' %s 2>&1; echo status=$?"
        % " ".join("-c '%s'" % line for line in lines)
    )
    assert "status=0" not in out, out
    out = json.dumps(datastore(r1, "candidate", ROUTING))
    assert refused[0] not in out, "the refused SID is in candidate: " + out

    text = "\n".join(sid_header() + [SID_LINE % valid, malformed(refused[1])]) + "\n"
    r1.cmd_raises("printf '%s' > /tmp/malformed.conf" % text.replace("\n", "\\n"))
    out = r1.cmd("timeout 60 vtysh -f /tmp/malformed.conf 2>&1; echo exit=$?")
    logger.info("vtysh -f:\n%s", out)
    assert "exit=0" not in out, out
    for name in ("candidate", "running"):
        out = json.dumps(datastore(r1, name, ROUTING))
        for prefix in [valid] + refused:
            assert prefix not in out, "%s of a refused file is in %s: %s" % (
                prefix,
                name,
                out,
            )
    refused_load_gone(r1, refused + [valid], "fcbb:bbbb:1:fea5::/64")
