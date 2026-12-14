# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A native session of mgmtd's frontend that a test drives one message at a
time, for what lib/fe_client.py's command line cannot do: send a request
while an earlier one waits for its answer (an edit during the session's
own commit), hold locks across several steps, release one cell, or lose
the connection while a commit runs.

NativeSession starts a driver in the router (DRIVER below) that keeps one
connection and one session. The test writes requests to the driver's
input, one JSON object a line. The driver sends each at once, without
waiting for an answer, and writes what it sent and every message mgmtd
sends back as JSON lines to a file of the router's log directory. The
test reads the answers from there: answer() is the answer to a request if
it came, wait_answer() waits for it.
"""

import json
import os
import subprocess

from lib import topotest

# The driver: argv is the directory above lib/ and the file of its records.
# Records: {"session": id} once connected, {"sent": req-id, "n": n} for the
# n-th request, {"req": req-id, "code": "error"|"edit"|"lock"|"commit",
# ...} for an answer, {"lost": true} when mgmtd closed the connection,
# {"closed": true} or {"dropped": true} at the driver's end.
DRIVER = r"""
import json, os, select, socket, struct, sys

sys.path.insert(0, sys.argv[1])
from lib import fe_client as fe

out = open(sys.argv[2], "a", buffering=1)


def put(**fields):
    out.write(json.dumps(fields) + "\n")


sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/var/run/frr/mgmtd_fe.sock")
sess = fe.Session(sock)
put(session=sess.sess_id)
HLEN = struct.calcsize(fe.MSG_FMT_HDR)
DS = {"running": fe.RUNNING_DS, "candidate": fe.CANDIDATE_DS}
ENGINE = {"legacy": 0, "md": 1}
ACTION = {
    "apply": fe.COMMIT_ACTION_APPLY,
    "abort": fe.COMMIT_ACTION_ABORT,
    "validate": fe.COMMIT_ACTION_VALIDATE,
}


def send(code, fixed, payload=b"", vsplit=0):
    req = sess.get_next_req_id()
    hdr = struct.pack(fe.MSG_FMT_HDR, code, vsplit, sess.sess_id, req)
    fe.send_msg(sock, fe.MGMT_MSG_MARKER_NATIVE, hdr + fixed + payload)
    return req


def text(data):
    return data.split(b"\0")[0].decode("utf-8", "replace")


def receive():
    raw, _ = fe.recv_msg(sock)
    code, vsplit, _, req = struct.unpack(fe.MSG_FMT_HDR, raw[:HLEN])
    body = raw[HLEN:]
    if code == fe.MSG_CODE_ERROR:
        error = struct.unpack(fe.MSG_FMT_ERROR, body[:8])[0]
        put(req=req, code="error", error=error, text=text(body[8:]))
    elif code == fe.MSG_CODE_EDIT_REPLY:
        put(req=req, code="edit", changed=bool(body[0]), text=text(body[8 + vsplit :]))
    elif code == fe.MSG_CODE_LOCK_REPLY:
        put(req=req, code="lock")
    elif code == fe.MSG_CODE_COMMIT_REPLY:
        put(req=req, code="commit", text=text(body[8:]))
    else:
        put(req=req, code=code)


def handle(cmd):
    if "lock" in cmd:
        fixed = struct.pack(
            "=BBB5x", DS[cmd["lock"]], int(cmd["on"]), ENGINE[cmd["engine"]]
        )
        return send(fe.MSG_CODE_LOCK, fixed)
    if "edit" in cmd:
        xpath = cmd["xpath"].encode("utf-8") + b"\0"
        data = b""
        if cmd.get("data") is not None:
            data = cmd["data"].encode("utf-8") + b"\0"
        fixed = struct.pack(
            fe.MSG_FMT_EDIT,
            fe.MSG_FORMAT_JSON,
            fe.EDIT_FLAG_IMPLICIT_COMMIT if cmd.get("commit") else 0,
            DS[cmd["ds"]],
            fe.EDIT_OPS[cmd["edit"]],
        )
        return send(fe.MSG_CODE_EDIT, fixed, xpath + data, len(xpath))
    if "commit" in cmd:
        fixed = struct.pack(
            "=BBBBBB2x",
            fe.CANDIDATE_DS,
            fe.RUNNING_DS,
            ACTION[cmd["commit"]],
            int(cmd.get("unlock", False)),
            ENGINE[cmd["engine"]],
            0,
        )
        return send(fe.MSG_CODE_COMMIT, fixed)
    raise ValueError("unknown request %r" % (cmd,))


pending = b""
while True:
    ready = select.select([0, sock], [], [])[0]
    if sock in ready:
        try:
            receive()
        except Exception as error:
            put(lost=True, why=str(error))
            sys.exit(0)
    if 0 not in ready:
        continue
    chunk = os.read(0, 65536)
    if not chunk:
        sock.close()
        put(dropped=True)
        sys.exit(0)
    pending += chunk
    while b"\n" in pending:
        line, pending = pending.split(b"\n", 1)
        cmd = json.loads(line)
        if cmd.get("drop"):
            sock.close()
            put(dropped=True)
            sys.exit(0)
        if cmd.get("close"):
            sess.close()
            put(closed=True)
            sys.exit(0)
        put(sent=handle(cmd), n=cmd["n"])
"""

# tests/topotests, the directory above lib/
TOPOTESTS = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def _wait(check, why, count=60):
    "check() answers something true within count half seconds: that answer."
    found = []

    def probe():
        value = check()
        if value:
            found.append(value)
            return True
        return False

    ok, _ = topotest.run_and_expect(probe, True, count=count, wait=0.5)
    assert ok, why
    return found[-1]


class NativeSession:
    """One session of mgmtd's native frontend in node, driven by the test.

    Every request method returns the request id at once, the answer is
    for answer() and wait_answer(). The session ends with close() (the
    session ends, then the connection), drop() (the connection closes,
    as when a client dies) or stop() (whatever still runs is ended; for a
    finally block)."""

    def __init__(self, node, name):
        self.node = node
        self.name = name
        self.records_path = os.path.join(node.gearlogdir, "native-%s.jsonl" % name)
        self.script = os.path.join(node.gearlogdir, "native-driver.py")
        with open(self.script, "w", encoding="utf-8") as script:
            script.write(DRIVER)
        with open(self.records_path, "w", encoding="utf-8"):
            pass
        self.errors = open(
            os.path.join(node.gearlogdir, "native-%s.err" % name),
            "w",
            encoding="utf-8",
        )
        self.count = 0
        self.proc = node.net.popen(
            ["python3", self.script, TOPOTESTS, self.records_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=self.errors,
            text=True,
        )
        self.session_id = _wait(
            lambda: self._first(lambda r: r.get("session")),
            "%s: the native session %s did not start" % (node.name, name),
        )["session"]

    def records(self):
        "Every record of the driver so far."
        with open(self.records_path, encoding="utf-8") as records:
            return [json.loads(line) for line in records if line.endswith("\n")]

    def _first(self, match):
        for record in self.records():
            if match(record):
                return record
        return None

    def _request(self, **cmd):
        assert self.proc.poll() is None, "%s: the driver of %s ended: %s" % (
            self.node.name,
            self.name,
            self.records(),
        )
        self.count += 1
        cmd["n"] = self.count
        self.proc.stdin.write(json.dumps(cmd) + "\n")
        self.proc.stdin.flush()
        count = self.count
        return _wait(
            lambda: self._first(lambda r: r.get("n") == count and "sent" in r),
            "%s: %s did not send %s" % (self.node.name, self.name, cmd),
        )["sent"]

    def lock(self, datastore, engine, on=True):
        """LOCK (on) or UNLOCK of engine ("legacy" or "md") on datastore
        ("candidate" or "running"): the request id."""
        return self._request(lock=datastore, engine=engine, on=on)

    def edit(self, op, xpath, data=None, datastore="candidate", commit=False):
        """An EDIT of datastore at xpath with data (a dict or JSON text,
        None for remove and delete), with commit committed by mgmtd at
        once (an edit of running always is): the request id."""
        if data is not None and not isinstance(data, str):
            data = json.dumps(data)
        return self._request(
            edit=op, xpath=xpath, data=data, ds=datastore, commit=commit
        )

    def commit(self, action="apply", engine="legacy", unlock=False):
        """A COMMIT of engine's modules from candidate to running, action
        "apply", "validate" or "abort": the request id."""
        return self._request(commit=action, engine=engine, unlock=unlock)

    def answer(self, req):
        "mgmtd's answer to the request req, None while there is none."
        return self._first(lambda r: r.get("req") == req and "code" in r)

    def wait_answer(self, req, why):
        "mgmtd's answer to the request req: it must come within 30 s."
        return _wait(lambda: self.answer(req), "%s: %s" % (self.node.name, why))

    def ok(self, req, code, why):
        "The answer to req is no error but a message of code: the answer."
        answer = self.wait_answer(req, why)
        assert answer["code"] == code, "%s: %s: %s" % (self.node.name, why, answer)
        return answer

    def lost(self):
        "mgmtd closed the connection."
        return self._first(lambda r: r.get("lost")) is not None

    def _end(self, cmd):
        if self.proc.poll() is None:
            self.proc.stdin.write(json.dumps(cmd) + "\n")
            self.proc.stdin.flush()
            _wait(
                lambda: self.proc.poll() is not None,
                "%s: the driver of %s did not end" % (self.node.name, self.name),
            )
        self.stop()

    def close(self):
        "End the session, then its connection."
        self._end({"close": True})

    def drop(self):
        "Close the connection without ending the session, as a dying client."
        self._end({"drop": True})

    def stop(self):
        "End the driver if it still runs. For a finally block."
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        if self.proc.stdin:
            self.proc.stdin.close()
            self.proc.stdin = None
        self.errors.close()


def session_gone(node, session_id):
    """A check for a wait: mgmtd has no frontend session session_id any
    more (None), else why not."""
    out = node.vtysh_cmd("show mgmt frontend-adapter all")
    for line in out.splitlines():
        words = line.split(":", 1)
        if words[0].strip() == "Session-Id" and words[1].strip() == str(session_id):
            return "session %s is there:\n%s" % (session_id, out)
    return None


def transactions(node):
    "How many transactions mgmtd has."
    out = node.vtysh_cmd("show mgmt transaction all")
    for line in out.splitlines():
        words = line.split()
        if words[:1] == ["Total:"]:
            return int(words[1])
    raise AssertionError("no transaction count:\n%s" % out)
