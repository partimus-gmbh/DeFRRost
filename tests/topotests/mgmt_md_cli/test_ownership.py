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
- an MD-CLI commit while a legacy file load has a SID pending: refused,
  naming the load, which holds both engines from its start to its end; the
  SID is applied at the end of the load, the MD-CLI commit after it;
- a global MD-CLI edit while another session's commit waits for zebra:
  the edit is refused or survives the commit, it is never lost;
- a frontend's implicit legacy commit refused because an MD-CLI commit
  holds the datastores: its SID leaves the candidate, a later legacy
  commit does not take it along;
- a legacy file load whose end-of-file commit zebra refuses, by vtysh -f
  and in a session that stays in the configuration mode: its SIDs leave
  the candidate, a later legacy commit does not take them along, the
  session's YANG section is refused;
- a file load refused while its session stays in the configuration mode:
  another session's legacy command is accepted right away, the refusal
  ended the load's hold on the datastores;
- a file-lock session that ends without its end-of-file commit, by `end`
  or because vtysh is killed: its lines leave the candidate, a later legacy
  commit does not take them along;
- a legacy command refused in the middle of its edits (a SID with a
  label libyang refuses), as the first line of a file load, after a valid
  line and on a terminal: none of its edits stays in the candidate, the
  valid line is applied.
"""

import base64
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
from lock_lib import sid_steps, sids_steps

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


def l3vpn(name):
    "The MD-CLI line that adds l3vpn name with a VRF of the same name."
    return '/configure services l3vpn "%s" vrf %s' % (name, name.lower())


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


def l3vpns(text):
    "The names of the l3vpn entries in the JSON of a contents() step."
    data = json.loads(text)
    return [e["name"] for e in data.get(MODULE, {}).get("l3vpn", [])]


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
    "A vtysh -c run, to mgmtd alone, that commits l3vpn name in an MD-CLI mode."
    line = l3vpn(name).replace('"', '\\"')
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
    """Stop zebra, start an MD-CLI commit of l3vpn name in the background and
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
            {"send": l3vpn("T40")},
            legacy(sid_lines("fcbb:bbbb:1:fe70::/64")),
            contents("running", ROOT),
            contents("candidate", ROOT),
            {"send": "discard"},
            {"send": "quit-config"},
        ],
    )
    assert not rejections(res[3]), res[3]
    expect_sid(r1, "fcbb:bbbb:1:fe70::/64")
    assert "T40" not in l3vpns(res[4]), (
        "a legacy commit took the MD-CLI edit: " + res[4]
    )
    assert "T40" in l3vpns(res[5]), "the MD-CLI edit left the candidate: " + res[5]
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
            {"send": l3vpn("T41")},
            legacy(REFUSED),
            contents("candidate", ROOT),
            contents("running", INTERFACES),
            contents("candidate", INTERFACES),
            {"send": "discard"},
            {"send": "quit-config"},
        ],
    )
    assert REFUSAL in res[3], res[3]
    assert "T41" in l3vpns(res[4]), (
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
            {"send": l3vpn("T42")},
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
    assert "T42" not in l3vpns(res[7]), res[7]
    assert "exit=0" in res[9], res[9]
    expect_sid(r1, "fcbb:bbbb:1:fe71::/64")
    assert services(r1) == {}
    assert services(r1, "candidate") == {}
    r1.cmd("rm -f %s /tmp/legacy.conf" % out)
    no_sid(r1, "fcbb:bbbb:1:fe70::/64")
    no_sid(r1, "fcbb:bbbb:1:fe71::/64")


def test_md_commit_next_to_legacy_file_load(tgen):
    """A legacy file load has a SID pending: an MD-CLI commit meanwhile is
    refused and names the load's session, the end of the file load applies
    the SID, and the MD-CLI commit takes after the load."""
    r1 = tgen.gears["r1"]
    md_commit = (
        "vtysh -c '/!md-cli' -c 'edit-config exclusive' -c '%s'"
        " -c 'commit' -c 'quit-config' 2>&1" % l3vpn("T43")
    )
    res = terminal(
        r1,
        [
            {"send": "configure terminal file-lock"},
            {"send": "XFRR_start_configuration"},
        ]
        + sid_steps("fcbb:bbbb:1:fe70::/64")
        + [
            HOLDERS,
            {"shell": md_commit},
            contents("running", ROUTING),
            {"send": "XFRR_end_configuration"},
            {"send": "end"},
        ],
    )
    load = holder_of(res[9], "legacy-cli")
    assert load is not None, "the load holds no lock:\n" + res[9]
    assert rejections(res[10]), "the MD-CLI commit was not refused:\n" + res[10]
    assert str(load) in res[10], "the refusal does not name the load %s:\n%s" % (
        load,
        res[10],
    )
    assert services(r1) == {}, services(r1)
    assert (
        "fcbb:bbbb:1:fe70::/64" not in res[11]
    ), "an MD-CLI commit took the pending SID"
    assert not rejections(res[12]), res[12]
    expect_sid(r1, "fcbb:bbbb:1:fe70::/64")

    out = r1.cmd(md_commit)
    assert not rejections(out), out
    assert [e["name"] for e in services(r1)["l3vpn"]] == ["T43"]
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
    no_sid(r1, "fcbb:bbbb:1:fe70::/64")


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
                {"send": l3vpn("T51")},
                {"send": "quit-config"},
                {"signal": ["zebra", "CONT"]},
            ],
        )
    finally:
        zebra(r1, "CONT")
    assert "holding" in res[3], "no commit held the datastores: " + res[3]
    wait_for(lambda: finished(r1, out), "the MD-CLI commit to end")
    assert "rc=0" in r1.cmd("cat " + out), r1.cmd("cat " + out)
    assert "T50" in [e["name"] for e in services(r1).get("l3vpn", [])]
    candidate = [e["name"] for e in services(r1, "candidate").get("l3vpn", [])]
    assert "holds the candidate" in res[4], (
        "the edit during the commit was not refused at once:\n" + res[4]
    )
    assert "T51" not in candidate, candidate
    assert "T51" not in [e["name"] for e in services(r1).get("l3vpn", [])]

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


def section_steps(name):
    "The terminal steps that send a YANG section with l3vpn name and load it."
    data = {MODULE: {"l3vpn": [{"name": name, "vrf": name.lower()}]}}
    code = base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")
    return [
        {"send": "XFRR_yang_section_data " + code},
        {"send": "XFRR_yang_section_load replace"},
    ]


def file_load_refused(node, refused, name, during):
    """A file-lock session stages the SIDs refused and a multicast address
    on lo, which zebra refuses: the end-of-file
    commit is refused. The session sends a YANG section with l3vpn name
    next, which is refused, then the steps during run while the session is
    still in the configuration mode. The output of the steps during."""
    steps = [
        {"send": "configure terminal file-lock"},
        {"send": "XFRR_start_configuration"},
    ]
    steps += sids_steps(refused)
    steps += [{"send": line} for line in REFUSED]
    steps += [{"send": "XFRR_end_configuration"}]
    first = len(steps) - 1
    steps += section_steps(name)
    res = terminal(node, steps + during + [{"send": "end"}])
    assert REFUSAL in res[first], res[first]
    assert rejections(res[first + 2]), "the section was not refused:\n" + res[first + 2]
    assert (
        services(node) == {} and services(node, "candidate") == {}
    ), "the section of a refused load was loaded: %s" % services(node, "candidate")
    return res[first + 3 :]


def test_refused_load_session_put_back(tgen):
    """A file-lock session stages two SIDs and its end-of-file commit is
    refused by zebra: candidate, running and staticd are as they were
    before the load, and the session's YANG section is refused."""
    r1 = tgen.gears["r1"]
    refused = ["fcbb:bbbb:1:fe84::/64", "fcbb:bbbb:1:fe85::/64"]
    file_load_refused(r1, refused, "T55", [])
    refused_load_gone(r1, refused, "fcbb:bbbb:1:fe86::/64")


def test_refused_load_releases_locks(tgen):
    """The end-of-file commit of a file-lock session is refused. While that
    session stays in the configuration mode, another session's legacy
    command is accepted right away: the refusal ended the load's hold on
    the datastores."""
    r1 = tgen.gears["r1"]
    refused = ["fcbb:bbbb:1:fe87::/64"]
    other = "fcbb:bbbb:1:fe88::/64"
    res = file_load_refused(
        r1,
        refused,
        "T56",
        [
            {
                "shell": "vtysh -c 'configure terminal' %s; echo status=$?"
                % " ".join("-c '%s'" % line for line in sid_lines(other))
            },
        ],
    )
    assert "could not lock" not in res[0], res[0]
    assert "status=0" in res[0], res[0]
    expect_sid(r1, other)
    out = json.dumps(datastore(r1, "running", ROUTING))
    assert other in out, "the other session's SID is not in running: " + out
    no_sid(r1, other)
    refused_load_gone(r1, refused, "fcbb:bbbb:1:fe89::/64")


def legacy_locked(node):
    "A session holds the legacy CLI's lock of the candidate."
    out = node.vtysh_cmd("show mgmt datastore candidate")
    return re.search(r"Locked:\s+True.*Engine: legacy-cli", out) is not None


def file_lock_staged(node, staged, ending):
    """A file-lock session stages the SIDs and ends with the steps ending,
    without its end-of-file commit. The output of the steps."""
    steps = [
        {"send": "configure terminal file-lock"},
        {"send": "XFRR_start_configuration"},
    ]
    steps += sids_steps(staged)
    res = terminal(node, steps + ending)
    for text in res[: len(steps)]:
        assert "%" not in text, "a staged line was refused: " + text
    wait_for(lambda: not legacy_locked(node), "the file-lock session to end")
    return res


def test_file_lock_end_without_commit(tgen):
    """A file-lock session stages two SIDs and leaves the configuration
    mode with `end`, without XFRR_end_configuration: the SIDs are in
    neither datastore, and a later legacy commit does not take them."""
    r1 = tgen.gears["r1"]
    staged = ["fcbb:bbbb:1:fe91::/64", "fcbb:bbbb:1:fe92::/64"]
    file_lock_staged(r1, staged, [{"send": "end"}])
    refused_load_gone(r1, staged, "fcbb:bbbb:1:fe93::/64")


def test_file_lock_killed_without_commit(tgen):
    """A file-lock session stages two SIDs and its vtysh is killed (the
    terminal ends it with SIGKILL after the last step): the SIDs are in
    neither datastore, and a later legacy commit does not take them."""
    r1 = tgen.gears["r1"]
    staged = ["fcbb:bbbb:1:fe94::/64", "fcbb:bbbb:1:fe95::/64"]
    file_lock_staged(r1, staged, [])
    refused_load_gone(r1, staged, "fcbb:bbbb:1:fe96::/64")


def malformed(prefix):
    """A SID line vtysh takes and libyang refuses at one of its later edits,
    the name of the VRF (longer than a VRF name may be)."""
    return (SID_LINE % prefix).replace("uN", "uDT4 vrf " + "v" * 37)


def candidate_sids():
    "A shell step: the routing configuration of the candidate, as JSON."
    return {
        "shell": "vtysh -c 'show mgmt datastore-contents candidate xpath %s json'"
        % ROUTING
    }


def test_refused_command_leaves_no_edits(tgen):
    """A legacy command whose edits fail after the first ones (the SID and
    its behavior are set, the name of its VRF is refused) leaves none of
    them in the candidate: as the first line of a file-lock session, after
    a valid line of one, and on its own on a terminal. The valid line is
    applied, and a later legacy commit takes none of the refused SIDs."""
    r1 = tgen.gears["r1"]
    refused = [
        "fcbb:bbbb:1:fea1::/64",
        "fcbb:bbbb:1:fea2::/64",
        "fcbb:bbbb:1:fea3::/64",
    ]
    valid = "fcbb:bbbb:1:fea4::/64"
    header = [{"send": line} for line in sid_header()]
    # the session goes back to the top of the configuration before the end
    # marker, as the text of a load does
    back = [{"send": "exit"}] * len(header)
    begin = [
        {"send": "configure terminal file-lock"},
        {"send": "XFRR_start_configuration"},
    ]
    first = begin + header + [{"send": malformed(refused[0])}, candidate_sids()]
    first += back + [{"send": "XFRR_end_configuration"}, {"send": "end"}]
    second = begin + header + [{"send": SID_LINE % valid}]
    second += [{"send": malformed(refused[1])}, candidate_sids()]
    second += back + [{"send": "XFRR_end_configuration"}, {"send": "end"}]
    res = terminal(r1, first + second)
    one = len(begin) + len(header)
    two = len(first) + one + 1
    assert "%" in res[one], "the malformed SID was taken: " + res[one]
    assert refused[0] not in res[one + 1], (
        "the refused SID is in candidate: " + res[one + 1]
    )
    assert "%" in res[two], "the malformed SID was taken: " + res[two]
    assert refused[1] not in res[two + 1], (
        "the refused SID is in candidate: " + res[two + 1]
    )
    assert valid in res[two + 1], "the valid SID is not in candidate: " + res[two + 1]
    expect_sid(r1, valid)
    lines = sid_header() + [malformed(refused[2])]
    out = r1.cmd(
        "vtysh -c 'configure terminal' %s 2>&1; echo status=$?"
        % " ".join("-c '%s'" % line for line in lines)
    )
    assert "status=0" not in out, out
    out = json.dumps(datastore(r1, "candidate", ROUTING))
    assert refused[2] not in out, "the refused SID is in candidate: " + out
    refused_load_gone(r1, refused, "fcbb:bbbb:1:fea5::/64")
    no_sid(r1, valid)
