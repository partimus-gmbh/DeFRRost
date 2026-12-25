#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Configuration load requests fed to mgmtd's vty directly.

A client of mgmtd's vty socket sends a request as vtysh does: a begin word
with the mode and whether the direct lines run, the payload in numbered
base64 chunks, a submit word with its length and SHA-256 digest. mgmtd
answers the submit with one line, "load-answer ...", its last line; notes
come before it as "% ..." lines. Each case checks the answer, the code of
the command and what running and the candidate hold afterwards: a replace,
a merge (with a leaf mgmtd applies itself), a load that changes nothing,
a refused line, a dirty candidate, a session in a mode of the MD-CLI, a
frame that is bare or piped, lines that only look like frames, a busy
load, a sender that goes after
its submit, the direct lines run, skipped and failing, a YANG section that
replaces the model-driven part in a merge and one that merges, and mgmtd
ending inside the commit of a load.
"""

import base64
import hashlib
import json
import os
import re
import signal
import subprocess
import sys

import pytest
from lib.fe_session import transactions
from lib.md_cli import md_ok
from lib.mgmt_apply_order import apply_state, hook, wait
from lib.mgmt_edit import mgmtd_asan_reports
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

HOLD_VALIDATE = "mgmt backend test hold-validate"
RELEASE_VALIDATE = "mgmt backend test release-validate"

# The client inside the router's namespaces. argv[1]: the frames as JSON,
# argv[2]: "read" to read every answer, "close" to close after the last
# frame, "wait" to read every answer and close only when stdin ends,
# argv[3]: "enable" to send the frames in the enable node, "view" to stay
# in the view node. Prints a JSON list of [frame, code, output] per
# answered frame.
CLIENT = r"""
import json, socket, sys

def answer(sock):
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return None, data.decode(errors="replace")
        data += chunk
        if len(data) >= 4 and data[-4:-1] == b"\0\0\0":
            return data[-1], data[:-4].decode(errors="replace")

frames = json.loads(sys.argv[1])
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/var/run/frr/mgmtd.vty")
if sys.argv[3] == "enable":
    sock.sendall(b"enable\0")
    answer(sock)
out = []
for i, frame in enumerate(frames):
    sock.sendall(frame.encode() + b"\0")
    if sys.argv[2] == "close" and i == len(frames) - 1:
        break
    code, text = answer(sock)
    out.append([frame, code, text])
print(json.dumps(out), flush=True)
if sys.argv[2] == "wait":
    sys.stdin.read()
sock.close()
"""


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra"]
    )
    tgen.start_router()
    r1 = tgen.gears["r1"]
    with open(os.path.join(r1.gearlogdir, "load_client.py"), "w") as f:
        f.write(CLIENT)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def payload(lines, section=None, divider="yang-config json"):
    """The payload of lines (text, or (kind, text) for an exit vtysh wrote),
    numbered from 1, and the YANG section behind its divider."""
    out, n = b"", 0
    for line in lines:
        if isinstance(line, tuple):
            out += b"%d x exit\n" % n
            continue
        n += 1
        out += b"%d f %s\n" % (n, line.encode())
    if section is not None:
        out += b"%d s %s\n" % (n + 1, divider.encode()) + section.encode()
    return out


def frames(data, mode="replace", direct="direct-skip"):
    "The frames of a request of data."
    out = ["XFRR_load_begin %s %s" % (mode, direct)]
    for seq, off in enumerate(range(0, len(data), 3000)):
        chunk = base64.b64encode(data[off : off + 3000]).decode()
        out.append("XFRR_load_chunk %d %s" % (seq, chunk))
    out.append("XFRR_load_submit %d %s" % (len(data), hashlib.sha256(data).hexdigest()))
    return out


def client_cmd(node, frame_list, how="read", cli_node="enable"):
    return [
        "python3",
        os.path.join(node.gearlogdir, "load_client.py"),
        json.dumps(frame_list),
        how,
        cli_node,
    ]


def send(node, frame_list, cli_node="enable"):
    "Send frame_list on one connection: [frame, code, output] per frame."
    out = node.net.cmd_raises(
        " ".join(
            "'%s'" % a.replace("'", "'\\''")
            for a in client_cmd(node, frame_list, cli_node=cli_node)
        )
    )
    logger.info("load client: %s", out)
    return json.loads(out)


def submit_answer(replies):
    "The submit's code and its output's last line, the answer."
    frame, code, text = replies[-1]
    assert frame.startswith("XFRR_load_submit"), replies
    lines = text.splitlines()
    return code, lines[-1] if lines else "", text


def load(node, data, mode="replace", direct="direct-skip"):
    code, answer, text = submit_answer(send(node, frames(data, mode, direct)))
    logger.info("load %s %s: %s %s\n%s", mode, direct, code, answer, text)
    return code, answer, text


def datastore(node, name, xpath="/frr-interface:lib"):
    out = node.vtysh_cmd(
        "show mgmt datastore-contents %s xpath %s json" % (name, xpath)
    )
    return json.loads(out) if out.strip() else {}


def descriptions(node, name="running"):
    tree = datastore(node, name).get("frr-interface:lib", {})
    return {i["name"]: i.get("description") for i in tree.get("interface", [])}


def same_candidate(node):
    "The candidate is running's copy."
    for xpath in ("/frr-interface:lib", "/frr-system:system"):
        assert datastore(node, "candidate", xpath) == datastore(
            node, "running", xpath
        ), xpath


def hold(node):
    hook(node, "zebra", HOLD_VALIDATE)


def release(node):
    node.net.cmd_status("vtysh -d zebra -c '%s'" % RELEASE_VALIDATE, warn=False)


def zebra_holds(node):
    state = apply_state(node, "zebra")
    return None if state.get("validateHeld") else "zebra keeps none: %s" % state


def mgmtd_log(node):
    with open(
        os.path.join(node.gearlogdir, "mgmtd.log"), encoding="utf-8", errors="replace"
    ) as f:
        return f.read()


def replace_text(description):
    return ["interface r1-eth0", " description %s" % description, ("x", "exit")]


def test_replace(tgen):
    "A replace commits the file as running: what the file lacks goes."
    r1 = tgen.gears["r1"]
    code, answer, text = load(r1, payload(replace_text("replaced")))
    assert answer == "load-answer committed", text
    assert code == 0, text
    assert descriptions(r1) == {"r1-eth0": "replaced"}
    same_candidate(r1)
    out = r1.vtysh_cmd("show interface r1-eth0 json")
    assert json.loads(out)["r1-eth0"].get("description") == "replaced", out


ALLOW_RESERVED = '{"frr-system:system": {"allow-reserved-ranges": true}}'


def test_merge(tgen):
    """A merge adds the file to running, a leaf of mgmtd's own (frr-system)
    among it."""
    r1 = tgen.gears["r1"]
    data = payload(
        ["interface lo", " description merged", ("x", "exit")], ALLOW_RESERVED
    )
    code, answer, text = load(r1, data, mode="merge")
    assert answer == "load-answer committed", text
    assert code == 0, text
    assert descriptions(r1) == {"r1-eth0": "replaced", "lo": "merged"}
    system = datastore(r1, "running", "/frr-system:system")
    assert (
        system.get("frr-system:system", {}).get("allow-reserved-ranges") is True
    ), system
    same_candidate(r1)


def test_unchanged(tgen):
    "A load of what running holds commits unchanged."
    r1 = tgen.gears["r1"]
    data = payload(
        ["interface lo", " description merged", ("x", "exit")], ALLOW_RESERVED
    )
    code, answer, text = load(r1, data, mode="merge")
    assert answer == "load-answer committed unchanged", text
    assert code == 0, text
    assert descriptions(r1) == {"r1-eth0": "replaced", "lo": "merged"}


def test_reserved_range_in_one_load(tgen):
    """An address of a reserved range in the text of a file is taken when
    the file's YANG section allows reserved ranges, and refused when the
    file does not: the text and the section are one commit. The file is
    running's, the address added."""
    r1 = tgen.gears["r1"]
    lines = ["interface r1-eth0", " description replaced", ("x", "exit")]
    lines += ["interface lo", " description merged", ("x", "exit")]
    address = ["interface lo", " ip address 127.3.0.1/32", ("x", "exit")]
    code, answer, text = load(r1, payload(lines + address))
    assert answer.startswith("load-answer refused "), text
    assert code != 0, text
    system = datastore(r1, "running", "/frr-system:system")
    assert (
        system.get("frr-system:system", {}).get("allow-reserved-ranges") is True
    ), system
    try:
        code, answer, text = load(r1, payload(lines + address, ALLOW_RESERVED))
        assert answer == "load-answer committed", text
        assert code == 0, text
        out = r1.vtysh_cmd("show interface lo json")
        assert "127.3.0.1/32" in out, out
    finally:
        code, answer, text = load(r1, payload(lines, ALLOW_RESERVED))
    assert answer in ("load-answer committed", "load-answer committed unchanged"), text
    assert descriptions(r1) == {"r1-eth0": "replaced", "lo": "merged"}


def test_refused_line(tgen):
    """A line that matches no command refuses the load with its number, a
    do line too: running stays."""
    r1 = tgen.gears["r1"]
    for line, n in (("no-such-command 1", 3), ("do show version", 3)):
        data = payload(["interface r1-eth0", " description refused", line])
        code, answer, text = load(r1, data)
        assert answer == "load-answer refused reason=classic-line line=%d" % n, text
        assert code != 0, text
        assert "%% line %d: " % n in text, text
        assert descriptions(r1) == {"r1-eth0": "replaced", "lo": "merged"}
        same_candidate(r1)


def test_dirty_candidate(tgen):
    """A candidate with changes that are not committed refuses the load and
    names the engine: the changes stay."""
    r1 = tgen.gears["r1"]
    md_ok(
        r1,
        [
            "edit-config global",
            '/configure services l3vpn "T5" vrf t5',
            "quit-config",
        ],
    )
    try:
        code, answer, text = load(r1, payload(replace_text("dirty")))
        assert answer == "load-answer refused reason=dirty names=md-cli", text
        assert code != 0, text
        assert descriptions(r1) == {"r1-eth0": "replaced", "lo": "merged"}
        services = datastore(r1, "candidate", "/frr-services:services")
        assert "T5" in json.dumps(services), services
    finally:
        md_ok(r1, ["edit-config global", "discard", "quit-config"])


def mdcli_frame(line):
    "A line of the MD-CLI as vtysh sends it to mgmtd."
    return "XFRR_mdcli exec x" + base64.b64encode(line.encode()).decode()


@pytest.mark.parametrize("mode", ["exclusive", "global", "read-only"])
def test_mdcli_mode_refuses_a_load(tgen, mode):
    """A session in a mode of the MD-CLI cannot begin a load: its begin
    word is refused, running stays. Once the session left the mode, its
    load commits."""
    r1 = tgen.gears["r1"]
    before = descriptions(r1)
    replies = send(
        r1,
        [mdcli_frame("edit-config " + mode)]
        + frames(payload(replace_text(mode)))
        + [mdcli_frame("quit-config")],
    )
    frame, code, text = replies[1]
    assert frame.startswith("XFRR_load_begin"), replies
    lines = text.splitlines()
    assert lines and lines[-1] == "load-answer refused reason=request", replies
    assert code != 0, replies
    assert descriptions(r1) == before
    same_candidate(r1)
    code, answer, text = load(r1, payload(replace_text("left " + mode)))
    assert answer == "load-answer committed", text


def test_frame_not_whole(tgen):
    """A bare chunk word and a submit with a pipe action are frames the
    codec reads as malformed: each refuses its request, its answer is not
    filtered. The frames after a refused chunk find no request and are
    refused, the submit commits nothing."""
    r1 = tgen.gears["r1"]
    before = descriptions(r1)
    frame_list = frames(payload(replace_text("bare")))
    replies = send(r1, frame_list[:1] + ["XFRR_load_chunk"] + frame_list[1:])
    frame, code, text = replies[1]
    assert frame == "XFRR_load_chunk", replies
    assert text.splitlines()[-1:] == ["load-answer refused reason=request"], replies
    # the status of every refusal of a request
    assert code == 13, replies
    refused_without_request(replies[2])
    _, answer, text = submit_answer(replies)
    assert answer.startswith("load-answer refused"), text
    assert descriptions(r1) == before

    frame_list = frames(payload(replace_text("piped")))
    frame_list[-1] += " | include nothing-matches-this"
    code, answer, text = submit_answer(send(r1, frame_list))
    assert answer == "load-answer refused reason=request", text
    assert code == 13, text
    assert descriptions(r1) == before
    same_candidate(r1)


ENDED = re.compile(
    r"Configuration load of session-id \d+ txn-id \d+ ended: (load-answer .*)$", re.M
)
EMPTY_SUBMIT = (
    "XFRR_load_submit 0 "
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
NO_REQUEST = "% No load request is begun on this connection: the frame is refused"


def ended(node):
    "The requests mgmtd's log says ended, in their order."
    return ENDED.findall(mgmtd_log(node))


def refused_without_request(reply):
    "A frame answered refused that found no request."
    frame, code, text = reply
    lines = text.splitlines()
    assert lines[-2:] == [NO_REQUEST, "load-answer refused reason=request"], reply
    assert code == 13, reply


@pytest.mark.parametrize(
    "line",
    ["XFRR_load_chunk\t\r", "XFRR_load_ch 0 QUFB", "XFRR_load_chunk\t0\tQUFB"],
    ids=["tab-cr", "abbreviated", "tabs"],
)
def test_no_frame_ends_the_request_once(tgen, line):
    """A line the codec does not read as a frame, behind a begin, ends the
    request once, with one answer in the log, and the CLI, which has no
    frame command, does not run it. An empty submit after it finds no
    request: nothing is committed."""
    r1 = tgen.gears["r1"]
    before_desc = descriptions(r1)
    before = len(ended(r1))
    replies = send(r1, ["XFRR_load_begin replace direct-skip", line, EMPTY_SUBMIT])
    frame, code, text = replies[1]
    assert code != 0 and "Unknown command" in text, replies
    assert "load-answer" not in text, replies
    refused_without_request(replies[2])
    wait(lambda: None if len(ended(r1)) > before else "no end logged", "no end")
    got = ended(r1)[before:]
    assert len(got) == 1 and got[0].startswith("load-answer refused"), got
    assert descriptions(r1) == before_desc
    same_candidate(r1)


def test_do_piped_begin_is_no_request(tgen):
    """`do` with a begin and a pipe action is a line for the CLI, which
    knows no frame: no request begins, the chunk after it finds none."""
    r1 = tgen.gears["r1"]
    before = len(ended(r1))
    replies = send(
        r1,
        [
            "do XFRR_load_begin replace direct-skip | include x",
            "XFRR_load_chunk 0 QUFB",
        ],
    )
    frame, code, text = replies[0]
    assert code != 0 and "load-answer" not in text, replies
    refused_without_request(replies[1])
    assert len(ended(r1)) == before


def test_frames_in_the_view_node(tgen):
    """Outside the enable node a frame word is a line for the CLI: a bare
    chunk word, a begin and a submit make no request, end none and are
    not answered as a load."""
    r1 = tgen.gears["r1"]
    before = len(ended(r1))
    frame_list = frames(payload(replace_text("view")))
    replies = send(r1, ["XFRR_load_chunk"] + frame_list, cli_node="view")
    for frame, code, text in replies:
        assert code != 0 and "load-answer" not in text, replies
    assert len(ended(r1)) == before
    assert "view" not in descriptions(r1).values()


def test_busy(tgen):
    """A load while another one's commit runs is answered busy with the
    holder, the first commits when its backend validates."""
    r1 = tgen.gears["r1"]
    hold(r1)
    first = r1.net.popen(
        client_cmd(r1, frames(payload(replace_text("first")))),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait(lambda: zebra_holds(r1), "the first load's commit did not reach zebra")
        code, answer, text = load(r1, payload(replace_text("second")))
        assert answer.startswith("load-answer busy holder=load:"), text
        assert code == 1, text
    finally:
        release(r1)
        out, _ = first.communicate(timeout=60)
    logger.info("first load: %s", out)
    code, answer, text = submit_answer(json.loads(out))
    assert answer == "load-answer committed", text
    assert descriptions(r1) == {"r1-eth0": "first"}


def test_sender_gone_after_submit(tgen):
    """A sender that goes after its submit changes only where the answer
    goes: the load commits, its answer is in the log."""
    r1 = tgen.gears["r1"]
    before = mgmtd_log(r1).count("ended: load-answer committed")
    hold(r1)
    try:
        r1.net.cmd_raises(
            " ".join(
                "'%s'" % a
                for a in client_cmd(r1, frames(payload(replace_text("gone"))), "close")
            )
        )
        wait(lambda: zebra_holds(r1), "the load's commit did not reach zebra")
    finally:
        release(r1)

    def logged():
        count = mgmtd_log(r1).count("ended: load-answer committed")
        return None if count > before else "not logged"

    wait(logged, "the answer of the load whose sender went is not in the log")
    wait(
        lambda: None if transactions(r1) == 0 else "a transaction",
        "the load's transaction stays",
    )
    assert descriptions(r1) == {"r1-eth0": "gone"}
    same_candidate(r1)


def test_answer_also_logged(tgen):
    """A sender that loses the connection before the answer cannot tell
    whether its load committed: every answer is in the log as well, with
    the request's session and transaction, also one the sender read."""
    r1 = tgen.gears["r1"]
    pattern = re.compile(
        r"Configuration load of session-id \d+ txn-id \d+ ended: (load-answer .*)$",
        re.M,
    )
    before = len(pattern.findall(mgmtd_log(r1)))
    code, answer, text = load(r1, payload(replace_text("logged")))
    assert answer == "load-answer committed", text
    code, answer, text = load(r1, payload(["no-such-command 1"]))
    assert answer.startswith("load-answer refused"), text

    def logged():
        got = pattern.findall(mgmtd_log(r1))[before:]
        want = ["load-answer committed", answer]
        return None if got == want else "logged %s, not %s" % (got, want)

    wait(logged, "the answers the sender read are not in the log")


def show_banner(node):
    replies = send(node, ["show running-config"])
    return [l for l in replies[-1][2].splitlines() if l.startswith("banner motd")]


def test_direct_lines(tgen):
    """The direct lines run after an accepted load when the request asks
    for it, not when it does not; one that fails is a problem with its
    line, the load is committed."""
    r1 = tgen.gears["r1"]
    data = payload(replace_text("direct") + ["banner motd line load-direct-run"])
    code, answer, text = load(r1, data, direct="direct-run")
    assert answer == "load-answer committed", text
    assert show_banner(r1) == ["banner motd line load-direct-run"]

    data = payload(replace_text("skip") + ["banner motd line load-direct-skip"])
    code, answer, text = load(r1, data, direct="direct-skip")
    assert answer == "load-answer committed", text
    assert descriptions(r1) == {"r1-eth0": "skip"}
    assert show_banner(r1) == ["banner motd line load-direct-run"]

    data = payload(replace_text("fails") + ["banner motd file /nonexistent/motd"])
    code, answer, text = load(r1, data, direct="direct-run")
    assert answer == "load-answer committed-with-problems line=3", text
    assert code == 1, text
    assert descriptions(r1) == {"r1-eth0": "fails"}


def services(node):
    "The l3vpn names of running's model-driven part, sorted."
    tree = datastore(node, "running", "/frr-services:services")
    return sorted(
        e["name"] for e in tree.get("frr-services:services", {}).get("l3vpn", [])
    )


def l3vpn_section(*names):
    return json.dumps(
        {
            "frr-services:services": {
                "l3vpn": [{"name": n, "vrf": n.lower()} for n in names]
            }
        }
    )


def test_section_replaces_in_a_merge(tgen):
    """A merge whose section's divider says replace replaces the
    model-driven part with the section, an empty one removes it: the
    classic part stays as running and the lines have it."""
    r1 = tgen.gears["r1"]
    data = payload(replace_text("kept"), l3vpn_section("S1"))
    code, answer, text = load(r1, data, mode="merge")
    assert answer == "load-answer committed", text
    assert services(r1) == ["S1"], text
    assert descriptions(r1)["r1-eth0"] == "kept", text
    classic = descriptions(r1)

    data = payload([], "{}", divider="yang-config json replace")
    code, answer, text = load(r1, data, mode="merge")
    assert answer == "load-answer committed", text
    assert services(r1) == [], "the model-driven part stayed"
    assert descriptions(r1) == classic, "the classic part changed"
    same_candidate(r1)


def test_section_merges_in_a_merge(tgen):
    """A merge whose section's divider has no replace word merges the
    section into the model-driven part. A divider with another word
    refuses the load as a section refusal: running stays."""
    r1 = tgen.gears["r1"]
    classic = replace_text("merged")
    for lines, name, want in ((classic, "S2", ["S2"]), ([], "S3", ["S2", "S3"])):
        code, answer, text = load(r1, payload(lines, l3vpn_section(name)), mode="merge")
        assert answer == "load-answer committed", text
        assert services(r1) == want, text
    assert descriptions(r1)["r1-eth0"] == "merged", "the classic part changed"

    data = payload([], "{}", divider="yang-config json merge")
    code, answer, text = load(r1, data, mode="merge")
    assert answer == "load-answer refused reason=section", text
    assert code != 0, text
    assert services(r1) == ["S2", "S3"]
    assert descriptions(r1)["r1-eth0"] == "merged"


# Sections that are no single JSON object: bytes behind the object, a
# second object, a second divider, bytes before the object, and values that
# are no object.
NOT_ONE_OBJECT = [
    "{}GARBAGE\n",
    l3vpn_section("G1") + "GARBAGE\n",
    "{}{}\n",
    "{}\n" + l3vpn_section("G2") + "\n",
    "{}\nyang-config json\n{}\n",
    "\ufeff{}\n",
    "x{}\n",
    "[]\n",
    "0\n",
    "false\n",
    "null\n",
    "\f\n",
]

# Sections of one object in white space, or of white space alone
ONE_OBJECT_OR_EMPTY = ["", " \n\t\r\n", "{}", " \n{} \n\n"]


def test_section_one_object(tgen):
    """A section is one JSON object with nothing but white space around it,
    or white space alone. Anything else refuses the load as a section
    refusal: running stays, its classic part too."""
    r1 = tgen.gears["r1"]
    kept = services(r1)
    classic = descriptions(r1)
    for section in NOT_ONE_OBJECT:
        code, answer, text = load(r1, payload(replace_text("refused"), section))
        assert answer == "load-answer refused reason=section", (section, text)
        assert code != 0, text
        assert services(r1) == kept, section
        assert descriptions(r1) == classic, section
    for section in ONE_OBJECT_OR_EMPTY:
        code, answer, text = load(r1, payload([], section), mode="merge")
        assert answer.startswith("load-answer committed"), (section, text)
        assert services(r1) == kept, section
        assert descriptions(r1) == classic, section
    same_candidate(r1)


def test_mgmtd_ends_inside_a_load(tgen):
    """mgmtd ends (SIGTERM) while the commit of a load waits for zebra: the
    sender is answered refused, terminating, and mgmtd ends cleanly."""
    r1 = tgen.gears["r1"]
    hold(r1)
    client = r1.net.popen(
        client_cmd(r1, frames(payload(replace_text("ended")))),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait(lambda: zebra_holds(r1), "the load's commit did not reach zebra")
        mgmtd = [p for name, p in r1.net.listDaemons() if name == "mgmtd"]
        assert len(mgmtd) == 1, "mgmtd: %s" % mgmtd
        assert mgmtd[0].signal(signal.SIGTERM), "mgmtd ended before SIGTERM"
        assert mgmtd[0].wait(30), "mgmtd did not end within 30 s of SIGTERM"
        r1.net.daemonsEndedByTest(["mgmtd"])
    finally:
        release(r1)
        try:
            out, _ = client.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            client.kill()
            out, _ = client.communicate()
    logger.info("load client: %s", out)
    code, answer, text = submit_answer(json.loads(out))
    assert answer == "load-answer refused reason=terminating", text
    reports = mgmtd_asan_reports(r1)
    assert not reports, "AddressSanitizer on mgmtd:\n%s" % reports[:4000]
    failed = [
        l for l in mgmtd_log(r1).splitlines() if ") failed" in l and "assertion (" in l
    ]
    assert not failed, "mgmtd failed an assertion:\n%s" % "\n".join(failed)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
