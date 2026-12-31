# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The decisions of tools/frr-reload.py that do no I/O, over all their inputs.

The tool is a template that configure fills in (tools/frr-reload.py.in).
Nothing these decisions read is filled in, so the template is loaded as it
is, from the source tree. No daemon and no vtysh runs.
"""

import importlib.machinery
import importlib.util
import itertools
import json
import os
import subprocess
import sys
import time

import pytest

SRCDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(name, loader)
    )
    loader.exec_module(module)
    return module


frr_reload = load("frr_reload", os.path.join(SRCDIR, "tools", "frr-reload.py.in"))


#
# The status of mgmtd's backends: `show mgmt backend-adapter all json`
#

# mgmtd/mgmt_be_adapter.c, be_adapter_init_state(): "not subscribed" is a
# connection that has not said which backend it is yet
IN_SYNC = ["sent", "none"]
NOT_IN_SYNC = ["held", "not in sync", "sending", "not subscribed"]
STATES = IN_SYNC + NOT_IN_SYNC

# initialConfig left out of the adapter
MISSING = "<missing>"
# what initialConfig can hold besides the six states
UNPARSEABLE = [MISSING, "bogus", "", "SENT", 7, None, ["sent"]]


def adapter(name, state):
    member = {"name": name, "clientId": 3, "holdsConfig": False}
    if state != MISSING:
        member["initialConfig"] = state
    return member


def status(adapters):
    return json.dumps({"startupConfig": {"complete": True}, "adapters": adapters})


def adapters_of(states):
    return [adapter("d%d" % i, state) for i, state in enumerate(states)]


# every sequence of up to two adapters over the six states and the values
# that are none of them
ALPHABET = STATES + UNPARSEABLE
SEQUENCES = [
    states for n in range(3) for states in itertools.product(ALPHABET, repeat=n)
]


@pytest.mark.parametrize("states", SEQUENCES, ids=repr)
def test_parse_backend_sync_every_state(states):
    sync = frr_reload.parse_backend_sync(status(adapters_of(states)))
    if any(state not in STATES for state in states):
        assert sync.error, sync
        assert sync.waiting == []
    else:
        assert sync.error is None, sync
        assert sync.waiting == [
            ("d%d" % i, state) for i, state in enumerate(states) if state in NOT_IN_SYNC
        ]
        assert sync.present == ["d%d" % i for i in range(len(states))]


@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "% mgmtd is not running",
        "{",
        "[]",
        "null",
        "{}",
        '{"adapters": {}}',
        '{"adapters": null}',
        '{"adapters": [1]}',
        '{"adapters": ["zebra"]}',
        '{"adapters": [{"initialConfig": "sent"}]}',
        '{"adapters": [{"name": "", "initialConfig": "sent"}]}',
        '{"adapters": [{"name": 7, "initialConfig": "sent"}]}',
        '{"adapters": [{"name": "zebra", "initialConfig": "sent"}, 1]}',
    ],
)
def test_parse_backend_sync_refuses_what_does_not_parse(text):
    sync = frr_reload.parse_backend_sync(text)
    assert sync.error, sync
    assert sync.waiting == []


def test_parse_backend_sync_no_adapter():
    sync = frr_reload.parse_backend_sync(status([]))
    assert sync.error is None and sync.waiting == [] and sync.present == []


def test_sync_result_no_adapter_is_not_in_sync():
    # mgmtd is a backend of its own: no adapter at all is no backend
    # connected yet, never every backend in sync
    sync = frr_reload.parse_backend_sync(status([]))
    assert frr_reload.sync_result(sync) == (
        frr_reload.RESULT_NOT_IN_SYNC,
        ["no backend is connected to mgmtd"],
    )


def test_sync_result_unidentified_connection_is_not_in_sync():
    sync = frr_reload.parse_backend_sync(
        status(
            [adapter("zebra", "sent"), adapter("init-client-fd-9", "not subscribed")]
        )
    )
    assert frr_reload.sync_result(sync) == (
        frr_reload.RESULT_NOT_IN_SYNC,
        ["init-client-fd-9 (not subscribed)"],
    )


@pytest.mark.parametrize("state", UNPARSEABLE, ids=repr)
def test_parse_backend_sync_names_the_adapter_it_refuses(state):
    sync = frr_reload.parse_backend_sync(
        status([adapter("zebra", "sent"), adapter("bgpd", state)])
    )
    assert "bgpd" in sync.error and "zebra" not in sync.error, sync


@pytest.mark.parametrize("states", SEQUENCES, ids=repr)
def test_sync_result_every_state(states):
    sync = frr_reload.parse_backend_sync(status(adapters_of(states)))
    result, names = frr_reload.sync_result(sync)
    if sync.error:
        assert result == frr_reload.RESULT_STATUS_UNPARSEABLE
        assert names == [sync.error]
    elif sync.waiting:
        assert result == frr_reload.RESULT_NOT_IN_SYNC
        assert names == ["%s (%s)" % waiting for waiting in sync.waiting]
    elif not states:
        assert result == frr_reload.RESULT_NOT_IN_SYNC
    else:
        assert result == frr_reload.RESULT_OK
        assert names == []


#
# The stages of a reload: what each result of each stage ends in
#

R = frr_reload
NAMES = ["bgpd", "line 12: neighbor 192.0.2.1 remote-as 65001"]

# (stage, result): end code (None: the next stage runs), the text stage runs
# after it, the write runs after it, and what the message says besides the
# names (nothing for a stage that goes on)
GO_ON = (None, True, True, [])
NOT_SAVED = "the file was not saved"
STAGE_ROWS = {
    ("read", "ok"): GO_ON,
    ("read", "not in sync"): (
        1,
        False,
        False,
        ["not in sync", "vtysh -b", "Nothing changed"],
    ),
    ("read", "status does not parse"): (
        1,
        False,
        False,
        ["does not parse", "Nothing changed"],
    ),
    ("read", "failed"): (
        1,
        False,
        False,
        ["could not read", "Nothing changed"],
    ),
    ("replace", "committed"): GO_ON,
    ("replace", "refused"): (
        1,
        False,
        False,
        ["refused", "Nothing changed"],
    ),
    ("replace", "committed with problems"): (
        2,
        False,
        False,
        ["with problems", "in running", "not applied", NOT_SAVED],
    ),
    ("replace", "unknown"): (
        3,
        False,
        False,
        ["not known", "show mgmt datastore-contents running", "not applied", NOT_SAVED],
    ),
    ("in sync", "ok"): GO_ON,
    ("in sync", "timeout"): (
        1,
        False,
        False,
        ["not in sync", "60 s", "in running", "not applied", NOT_SAVED],
    ),
    ("in sync", "status does not parse"): (
        1,
        False,
        False,
        ["does not parse", "in running", "not applied", NOT_SAVED],
    ),
    ("text", "ok"): (None, False, True, []),
    ("text", "failed"): (
        1,
        False,
        False,
        ["failed", "in running", NOT_SAVED],
    ),
    ("write", "ok"): (0, False, False, []),
    # the file has lines running does not have after every stage: mgmtd's
    # own lines are not reloaded, and the reload says so
    ("write", "lines not applied"): (
        0,
        False,
        False,
        ["mgmtd's own lines", "are not reloaded", "Running does not have"],
    ),
    ("write", "saved without lines"): (
        0,
        False,
        False,
        ["mgmtd's own lines", "are not reloaded", "no longer has"],
    ),
    ("write", "failed"): (
        1,
        False,
        False,
        ["Running is changed", NOT_SAVED],
    ),
}

STAGES = ["read", "replace", "in sync", "text", "write"]
RESULTS = [
    "ok",
    "not in sync",
    "status does not parse",
    "committed",
    "committed with problems",
    "refused",
    "unknown",
    "timeout",
    "failed",
    "lines not applied",
    "saved without lines",
]


def test_stages_in_order():
    assert list(R.RELOAD_STAGES) == STAGES
    assert [R.STAGE_READ, R.STAGE_REPLACE, R.STAGE_IN_SYNC] == STAGES[:3]
    assert [R.STAGE_TEXT, R.STAGE_WRITE] == STAGES[3:]


def test_results_named():
    named = [
        R.RESULT_OK,
        R.RESULT_NOT_IN_SYNC,
        R.RESULT_STATUS_UNPARSEABLE,
        R.RESULT_COMMITTED,
        R.RESULT_WITH_PROBLEMS,
        R.RESULT_REFUSED,
        R.RESULT_UNKNOWN,
        R.RESULT_TIMEOUT,
        R.RESULT_FAILED,
        R.RESULT_NOT_APPLIED,
        R.RESULT_SAVED_WITHOUT,
    ]
    assert named == RESULTS


@pytest.mark.parametrize("row", sorted(STAGE_ROWS), ids=repr)
def test_stage_decision_every_row(row):
    end, text, write, words = STAGE_ROWS[row]
    decision = R.stage_decision(row[0], row[1], NAMES)
    assert (decision.end, decision.text, decision.write) == (end, text, write)
    if end is None or not words:
        assert decision.say is None
        return
    for word in NAMES + words:
        assert word in decision.say, (word, decision.say)


@pytest.mark.parametrize(
    "row", sorted(r for r in STAGE_ROWS if STAGE_ROWS[r][3]), ids=repr
)
def test_stage_decision_without_names(row):
    decision = R.stage_decision(row[0], row[1], [])
    assert "none named" in decision.say, decision.say


@pytest.mark.parametrize(
    "row",
    [r for r in itertools.product(STAGES, RESULTS) if r not in STAGE_ROWS],
    ids=repr,
)
def test_stage_decision_refuses_a_result_its_stage_has_not(row):
    with pytest.raises(ValueError):
        R.stage_decision(row[0], row[1], NAMES)


#
# The load of mgmtd's share through vtysh: its exit code
#

LOAD_EXITS = {0: "committed", 2: "committed with problems", 1: "refused", 3: "unknown"}


@pytest.mark.parametrize("code", list(range(-64, 256)) + [None])
def test_replace_result_every_exit_code(code):
    # every other code, a signal and no code at all: the answer did not arrive
    assert R.replace_result(code) == LOAD_EXITS.get(code, "unknown")


def test_replace_results_are_the_stage_results():
    for code, result in LOAD_EXITS.items():
        assert R.stage_decision("replace", R.replace_result(code), NAMES)


#
# The wait for every backend in sync after mgmtd committed its share, on a
# clock of the test's own: nothing sleeps
#


class Clock:
    """now() and sleep() of the wait, and its polls of mgmtd's status: the
    status of poll i is texts[i], the last one again after the list."""

    def __init__(self, texts, backends=("d0", "d1", "d2"), takes=0):
        self.texts = texts
        self.backends = backends
        self.takes = takes
        self.t = 0
        self.polls = []

    def now(self):
        return self.t

    def sleep(self, seconds):
        assert seconds > 0, seconds
        self.t += seconds

    def poll(self):
        self.polls.append(self.t)
        self.t += self.takes
        return self.texts[min(len(self.polls), len(self.texts)) - 1]

    def wait(self, **bounds):
        return R.wait_backends_in_sync(
            self.poll, self.now, self.sleep, self.backends, **bounds
        )


SYNCED = status(adapters_of(["sent", "none", "sent"]))
BOUNDS = {"bound": 10, "interval": 1}


def waiting(state):
    return status(adapters_of(["sent", state, "sent"]))


def test_wait_in_sync_at_once():
    clock = Clock([SYNCED])
    assert clock.wait(**BOUNDS) == ("ok", [])
    assert clock.polls == [0] and clock.t == 0


@pytest.mark.parametrize("state", NOT_IN_SYNC)
@pytest.mark.parametrize("polls", [1, 2, 5, 10])
def test_wait_in_sync_after_polls(state, polls):
    # the poll at the bound itself still counts
    clock = Clock([waiting(state)] * polls + [SYNCED])
    assert clock.wait(**BOUNDS) == ("ok", [])
    assert clock.polls == list(range(polls + 1))


@pytest.mark.parametrize("state", NOT_IN_SYNC)
def test_wait_never_in_sync(state):
    clock = Clock([waiting(state)])
    assert clock.wait(**BOUNDS) == ("timeout", ["d1 (%s)" % state])
    assert clock.polls == list(range(11)) and clock.t == 10


@pytest.mark.parametrize("state", NOT_IN_SYNC)
def test_wait_in_sync_after_the_bound(state):
    clock = Clock([waiting(state)] * 11 + [SYNCED])
    assert clock.wait(**BOUNDS)[0] == "timeout"
    assert len(clock.polls) == 11 and clock.t == 10


def test_wait_last_poll_at_the_bound():
    # an interval that does not divide the bound: the last sleep is shorter
    clock = Clock([waiting("sending")])
    assert clock.wait(bound=10, interval=3)[0] == "timeout"
    assert clock.polls == [0, 3, 6, 9, 10] and clock.t == 10


def test_wait_names_the_last_poll():
    clock = Clock(
        [
            status([adapter("bgpd", "held"), adapter("zebra", "sending")]),
            status([adapter("bgpd", "sent"), adapter("zebra", "sending")]),
        ],
        backends=("bgpd", "zebra"),
    )
    assert clock.wait(**BOUNDS) == ("timeout", ["zebra (sending)"])


@pytest.mark.parametrize(
    "text", [None, "", "{", status([adapter("zebra", MISSING)])], ids=repr
)
@pytest.mark.parametrize("polls", [0, 1, 3])
def test_wait_ends_at_a_status_that_does_not_parse(text, polls):
    clock = Clock([waiting("sending")] * polls + [text, SYNCED])
    result, names = clock.wait(**BOUNDS)
    assert result == "status does not parse"
    assert names == [R.parse_backend_sync(text).error]
    assert len(clock.polls) == polls + 1 and clock.t == polls


def test_wait_backend_gone_is_not_in_sync():
    # a backend present at the start that is missing from a poll is gone:
    # its configuration may never have arrived
    gone = status(adapters_of(["sent", "sent"]))
    clock = Clock([gone])
    assert clock.wait(**BOUNDS) == ("timeout", ["d2 (gone)"])
    assert len(clock.polls) == 11


def test_wait_backend_back_in_sync():
    gone = status(adapters_of(["sent", "sent"]))
    clock = Clock([gone, waiting("sending"), SYNCED])
    assert clock.wait(**BOUNDS) == ("ok", [])
    assert len(clock.polls) == 3


def test_wait_backend_that_reconnects_and_leaves_again():
    # sending after a reconnect, then gone before it is in sync: the polls
    # that show only backends in sync are no answer that every one is
    gone = status(adapters_of(["sent", "sent"]))
    clock = Clock([waiting("sending"), gone])
    assert clock.wait(**BOUNDS) == ("timeout", ["d2 (gone)"])


def test_wait_names_gone_and_waiting():
    text = status(
        [adapter("d0", "sending"), adapter("init-client-fd-7", "not subscribed")]
    )
    clock = Clock([text])
    assert clock.wait(**BOUNDS) == (
        "timeout",
        ["d0 (sending)", "init-client-fd-7 (not subscribed)", "d1 (gone)", "d2 (gone)"],
    )


def test_wait_unidentified_connection_is_not_in_sync():
    text = status(
        adapters_of(["sent", "none", "sent"])
        + [adapter("init-client-fd-4", "not subscribed")]
    )
    clock = Clock([text] * 3 + [SYNCED])
    assert clock.wait(**BOUNDS) == ("ok", [])
    assert len(clock.polls) == 4


def test_wait_new_backend_waited_for():
    text = status(adapters_of(["sent", "none", "sent", "sending"]))
    clock = Clock([text])
    assert clock.wait(**BOUNDS) == ("timeout", ["d3 (sending)"])


def test_wait_answer_after_the_bound_is_not_in_sync():
    # a poll asked before the bound whose answer arrives after it
    clock = Clock([waiting("sending")] * 2 + [SYNCED], takes=3)
    assert clock.wait(**BOUNDS) == ("timeout", ["mgmtd's status came after the bound"])
    assert clock.polls == [0, 4, 8] and clock.t == 11


def test_wait_answer_at_the_bound_is_in_sync():
    clock = Clock([waiting("sending"), SYNCED], takes=4.5)
    assert clock.wait(**BOUNDS) == ("ok", [])
    assert clock.polls == [0, 5.5] and clock.t == 10


def test_vtysh_call_has_a_time_limit(tmp_path):
    # a status query that does not answer is a failed query, not a hang
    vtysh = tmp_path / "vtysh"
    vtysh.write_text("#!/bin/sh\nexec sleep 30\n")
    vtysh.chmod(0o755)
    call = R.Vtysh(str(tmp_path), str(tmp_path))
    t0 = time.monotonic()
    with pytest.raises(R.VtyshException, match="within"):
        call("show mgmt backend-adapter all json", timeout=0.5)
    assert time.monotonic() - t0 < 10


def run_tool(tmp_path, what, check):
    """The run of the tool with a vtysh that answers a check of a file by the
    shell lines check, and what that vtysh was given of each file: the option in
    front of its name, its name and its text."""
    vtysh = tmp_path / "vtysh"
    (tmp_path / "run").mkdir()
    (tmp_path / "status").write_text(status(adapters_of(["sent"])))
    vtysh.write_text(
        '#!/bin/sh\ncd %s\nshift 2\ncase "$*" in\n'
        '--check-format*) echo "check $2 $(cat "$2")" >> given; %s ;;\n'
        '"-m -f -") cat ;;\n'
        '"-m -f "*) echo "mark $3 $(cat "$3")" >> given; cat "$3" ;;\n'
        "*backend-adapter*) cat status ;;\nesac\n" % (tmp_path, check)
    )
    vtysh.chmod(0o755)
    path = tmp_path / "frr.conf"
    path.write_text("hostname r1\n")
    command = [sys.executable, os.path.join(SRCDIR, "tools", "frr-reload.py.in")]
    command += [what, "--bindir", str(tmp_path), "--confdir", str(tmp_path)]
    command += ["--rundir", str(tmp_path / "run"), "--logfile", str(tmp_path / "log")]
    run = subprocess.run(
        command + [str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        timeout=60,
    )
    given = [line.split(None, 2) for line in open(str(tmp_path / "given"))]
    return run, path, given


@pytest.mark.parametrize("what", ["--reload", "--test"])
def test_an_old_file_is_named(tmp_path, what):
    """A file that vtysh refuses ends the tool in front of everything else, with
    what vtysh says of it and the name that the operator gave."""
    run, path, given = run_tool(
        tmp_path,
        what,
        'echo "%% $2: an old format" >&2; echo "Convert it: $2" >&2; exit 1',
    )
    assert run.returncode == 1
    assert "%% %s: an old format\nConvert it: %s\n" % (path, path) in run.stderr
    assert [option for option, _, _ in given] == ["check"]


@pytest.mark.parametrize("what", ["--reload", "--test"])
def test_the_file_that_was_asked_about_is_read(tmp_path, what):
    "A change of the file behind the check of vtysh changes nothing for the tool."
    run, path, given = run_tool(tmp_path, what, "echo hostname late > frr.conf")
    assert path.read_text() == "hostname late\n"
    assert [option for option, _, _ in given][:2] == ["check", "mark"], run.stderr
    assert {text for _, _, text in given} == {"hostname r1\n"}
    assert len({name for _, name, _ in given}) == 1
    # no copy is left
    assert not os.path.exists(given[0][1]) and os.listdir(str(tmp_path / "run")) == []


@pytest.mark.parametrize("what", ["--reload", "--test"])
def test_a_check_that_fails_without_a_word_refuses(tmp_path, what):
    run, path, given = run_tool(tmp_path, what, "exit 7")
    assert run.returncode == 1
    assert str(path) in run.stderr and "status 7" in run.stderr
    assert [option for option, _, _ in given] == ["check"]


def test_status_time_limit():
    assert 0 < R.RELOAD_STATUS_SEC < R.RELOAD_SYNC_WAIT_SEC


def test_wait_default_bound():
    clock = Clock([waiting("held")])
    assert clock.wait()[0] == "timeout"
    assert R.RELOAD_SYNC_WAIT_SEC == 60 and clock.t == 60
    assert 0 < R.RELOAD_SYNC_POLL_SEC <= 1
    assert len(clock.polls) == 60 / R.RELOAD_SYNC_POLL_SEC + 1


@pytest.mark.parametrize(
    "texts",
    [[SYNCED], [waiting("held")], ["{"]],
    ids=["ok", "timeout", "status does not parse"],
)
def test_wait_results_are_the_stage_results(texts):
    result, names = Clock(texts).wait(**BOUNDS)
    assert (R.STAGE_IN_SYNC, result) in R.STAGE_TABLE
    assert R.stage_decision(R.STAGE_IN_SYNC, result, names)


#
# --daemon: a reload of one daemon's text
#

mgmt_backends = load(
    "mgmt_backends", os.path.join(SRCDIR, "python", "mgmt_backends.py")
)
CLIENTS = mgmt_backends.clients()
# a reload replaces mgmtd's share of the file whole: a daemon that can take
# configuration from mgmtd has no share of its own to reload alone
REFUSED = ["mgmtd"] + CLIENTS
NOT_DAEMONS = ["ripd", "babeld", "eigrpd", "watchfrr", "vtysh", "bogus", "all"]


def test_daemon_option_none():
    assert R.daemon_option_refusal("", CLIENTS) is None


def test_daemon_option_refused_for_sharpd():
    # sharpd is a client of mgmtd as well: no daemon is kept
    assert "sharpd" in CLIENTS
    assert "--daemon sharpd is refused" in R.daemon_option_refusal("sharpd", CLIENTS)
    assert not hasattr(R, "DAEMON_OPTION_KEPT")


@pytest.mark.parametrize("daemon", REFUSED)
def test_daemon_option_refused_for_mgmtd_and_its_clients(daemon):
    say = R.daemon_option_refusal(daemon, CLIENTS)
    assert "--daemon %s" % daemon in say, say
    assert "mgmtd" in say and "without --daemon" in say, say


@pytest.mark.parametrize("daemon", NOT_DAEMONS)
def test_daemon_option_not_a_daemon(daemon):
    say = R.daemon_option_refusal(daemon, CLIENTS)
    assert say == "Daemon %s is not a valid option for 'show running-config'" % daemon


@pytest.mark.parametrize("daemon", ["zebra", "isisd"])
def test_daemon_option_follows_the_clients_handed_in(daemon):
    assert "not a valid option" in R.daemon_option_refusal(daemon, [])
    assert "without --daemon" in R.daemon_option_refusal(daemon, [daemon])


@pytest.mark.parametrize("clients", [[], ["sharpd"], ["mgmtd"], CLIENTS], ids=repr)
def test_daemon_option_mgmtd_and_sharpd_whatever_the_clients(clients):
    assert "without --daemon" in R.daemon_option_refusal("mgmtd", clients)
    assert R.daemon_option_refusal("sharpd", clients) is not None


#
# The run of a reload: the stages in order over effects of the test's own,
# every result of every stage after every result of the stages before it
#

# what vtysh's load says besides its exit code: mgmtd's answer and a line
# of its own
LOAD_SAID = (
    "load-answer refused reason=backend names=bgpd,zebra\n\n"
    "  % mgmtd: commit failed  \n"
)
LOAD_NAMES = ["refused by bgpd, zebra", "mgmtd: commit failed"]
# exit codes of the load: its four answers, a code it has not, a signal and
# no code at all
LOAD_CODES = [0, 1, 2, 3, 4, 255, -9, None]
READ_RESULTS = ["ok", "not in sync", "status does not parse", "failed"]
# the statuses mgmtd gives while the reload waits: the result of the wait
SYNC_CASES = {
    "at once": ([SYNCED], "ok"),
    "after polls": ([waiting("held")] * 3 + [SYNCED], "ok"),
    "never": ([waiting("sending")], "timeout"),
    "breaks": ([waiting("held"), "{"], "status does not parse"),
    "no status": ([None], "status does not parse"),
}
TEXT_RESULTS = ["ok", "failed"]
WRITE_RESULTS = ["ok", "failed", "lines not applied", "saved without lines"]
STAGE_NAMES = {
    "read": ["the file"],
    "text": ["bgpd", "line 7"],
    "write": ["write"],
}
ALL_STAGES = ("read", "replace", "in sync", "text", "write")


class Run:
    """The effects of one reload: each stage gives the result it is told,
    and every effect called is written down in order."""

    def __init__(self, read="ok", code=0, sync="at once", text="ok", write="ok"):
        self.results = {"read": read, "text": text, "write": write}
        self.code = code
        self.clock = Clock(SYNC_CASES[sync][0])
        self.calls = []
        self.said = []

    def stage(self, name):
        def effect():
            self.calls.append(name)
            result = self.results[name]
            return result, STAGE_NAMES[name] if result != "ok" else []

        return effect

    def read(self):
        # the text delta is taken here, from running before the replace,
        # and only when the read lets the reload go on
        result, names = self.stage("read")()
        if result != "ok":
            return result, names, None
        self.delta = (["the adds"], ["the deletes"])
        backends = self.clock.backends
        return result, names, R.ReadState(delta=self.delta, backends=backends)

    def text(self, read):
        self.text_got = read
        return self.stage("text")()

    def replace(self):
        self.calls.append("replace")
        return self.code, LOAD_SAID

    def poll(self):
        if not self.clock.polls:
            self.calls.append("in sync")
        return self.clock.poll()

    def effects(self):
        return R.ReloadEffects(
            read=self.read,
            replace=self.replace,
            poll=self.poll,
            now=self.clock.now,
            sleep=self.clock.sleep,
            text=self.text,
            write=self.stage("write"),
            say=self.said.append,
        )

    def run(self, stages):
        return R.run_reload(self.effects(), stages)


def expected(stages, read, code, sync, text, write):
    """What the reload must do, from the rows of this file alone: the exit
    code, the effects called in order, and the stage, result and names of
    the end that is said (None when none is)."""
    results = {
        "read": (read, STAGE_NAMES["read"] if read != "ok" else []),
        "replace": (
            LOAD_EXITS.get(code, "unknown"),
            LOAD_NAMES if code != 0 else [],
        ),
        "in sync": (SYNC_CASES[sync][1], None),
        "text": (text, STAGE_NAMES["text"] if text != "ok" else []),
        "write": (write, STAGE_NAMES["write"] if write != "ok" else []),
    }
    calls = []
    for stage in stages:
        calls.append(stage)
        result, names = results[stage]
        end = STAGE_ROWS[(stage, result)][0]
        if end is not None:
            said = end or STAGE_ROWS[(stage, result)][3]
            return end, calls, (stage, result, names) if said else None
    raise AssertionError("the write ends every reload")


RUNS = list(
    itertools.product(
        READ_RESULTS, LOAD_CODES, sorted(SYNC_CASES), TEXT_RESULTS, WRITE_RESULTS
    )
)


def check_run(stages, read, code, sync, text, write):
    run = Run(read, code, sync, text, write)
    end, calls, said = expected(stages, read, code, sync, text, write)
    assert run.run(stages) == end
    # nothing runs after the stage that ended the reload: no text after a
    # replace that did not commit cleanly, no write after a failed stage,
    # and nothing undoes the replace when a later stage fails
    assert run.calls == calls
    assert run.calls.count("replace") <= 1
    if said is None:
        assert run.said == []
        return
    assert len(run.said) == 1, run.said
    stage, result, names = said
    if names is None:
        # the wait names the backends of its last poll
        names = R.sync_result(R.parse_backend_sync(run.clock.texts[-1]))[1]
    assert run.said[0] == R.stage_decision(stage, result, names).say


@pytest.mark.parametrize("read,code,sync,text,write", RUNS, ids=repr)
def test_run_reload_every_stage_result(read, code, sync, text, write):
    check_run(ALL_STAGES, read, code, sync, text, write)


def test_run_reload_text_gets_the_delta_of_the_read():
    # the text stage applies the delta of running before the replace: it
    # is handed the read's, taken before the replace ran
    run = Run()
    assert run.run(ALL_STAGES) == 0
    assert run.calls == list(ALL_STAGES)
    assert run.text_got.delta is run.delta


@pytest.mark.parametrize("read", [r for r in READ_RESULTS if r != "ok"])
def test_run_reload_takes_no_delta_when_the_read_refuses(read):
    run = Run(read=read)
    assert run.run(ALL_STAGES) == 1
    assert run.calls == ["read"]
    assert not hasattr(run, "delta") and not hasattr(run, "text_got")


def test_run_reload_waits_for_the_backends_of_the_read():
    # a backend of the read that leaves during the wait is not in sync
    run = Run()
    run.clock = Clock([status(adapters_of(["sent", "sent"]))])
    assert run.run(ALL_STAGES) == 1
    assert run.calls == ["read", "replace", "in sync"]
    assert "d2 (gone)" in run.said[0]


@pytest.mark.parametrize(
    "left,due,result",
    [
        (False, False, "ok"),
        (False, True, "ok"),
        (True, False, "lines not applied"),
        (True, True, "saved without lines"),
    ],
)
def test_write_result(left, due, result):
    # lines of the file that running does not have after every stage, and
    # whether the file is written: a written file is said to have lost them
    assert R.write_result(left, due) == result
    assert (R.STAGE_WRITE, result) in R.STAGE_TABLE


def test_preview_says_mgmtd_lines_are_not_reloaded():
    assert "mgmtd's own lines" in R.PREVIEW_NOT_RELOADED
    assert "--reload" in R.PREVIEW_NOT_RELOADED


def test_run_reload_default_stages():
    run = Run()
    assert R.run_reload(run.effects()) == 0
    assert run.calls == list(ALL_STAGES)


def test_run_reload_waits_out_the_bound():
    run = Run(sync="never")
    assert run.run(ALL_STAGES) == 1
    assert run.clock.t == 60
    assert run.calls == ["read", "replace", "in sync"]


def test_run_reload_refuses_a_stage_it_has_not():
    with pytest.raises(ValueError):
        Run().run(("read", "bogus"))


def test_reload_has_no_stages_of_one_daemon():
    # a reload is never one of one daemon: no daemon is kept
    assert not hasattr(R, "reload_stages") and not hasattr(R, "text_delivery")


@pytest.mark.parametrize(
    "text,lines",
    [
        (None, []),
        ("", []),
        ("\n \n", []),
        (
            LOAD_SAID,
            [
                "load-answer refused reason=backend names=bgpd,zebra",
                "% mgmtd: commit failed",
            ],
        ),
        ("one", ["one"]),
    ],
    ids=repr,
)
def test_said_lines(text, lines):
    assert R.said_lines(text) == lines


#
# What vtysh's load says: mgmtd's answer line and vtysh's own lines, as the
# names of the replace stage's end
#


@pytest.mark.parametrize(
    "output,names",
    [
        (None, []),
        ("", []),
        ("load-answer committed\n", []),
        ("load-answer committed unchanged\n", []),
        ("load-answer committed-with-problems names=bgpd,zebra\n", ["bgpd", "zebra"]),
        (
            "load-answer committed-with-problems unchanged line=4\n",
            ["line 4"],
        ),
        (
            "load-answer committed-with-problems line=9 names=staticd\n",
            ["line 9", "staticd"],
        ),
        (
            "load-answer refused reason=validation line=12\n",
            ["validation failed at line 12"],
        ),
        ("load-answer refused reason=validation\n", ["validation failed"]),
        ("load-answer refused reason=backend names=bgpd\n", ["refused by bgpd"]),
        (
            "load-answer refused reason=dirty names=frr-services,frr-route-map\n",
            ["the candidate has changes not committed in frr-services, frr-route-map"],
        ),
        (
            "load-answer refused reason=dirty\n",
            ["the candidate has changes not committed"],
        ),
        (
            "load-answer refused reason=classic-line line=3\n",
            ["a line it does not take in a load at line 3"],
        ),
        ("load-answer refused reason=section\n", ["its YANG section is not valid"]),
        ("load-answer refused reason=request\n", ["the request is not valid"]),
        ("load-answer refused reason=terminating\n", ["mgmtd is ending"]),
        ("load-answer busy holder=vtysh-1234\n", ["busy, held by vtysh-1234"]),
        (
            "% mgmtd's share of /tmp/x.conf was not submitted\n",
            ["mgmtd's share of /tmp/x.conf was not submitted"],
        ),
        (
            "% mgmtd did not answer the load of /tmp/x.conf: whether it was"
            " committed is unknown\n",
            [
                "mgmtd did not answer the load of /tmp/x.conf: whether it was"
                " committed is unknown"
            ],
        ),
        # an answer line vtysh has not: said as it is
        ("load-answer maybe\n", ["load-answer maybe"]),
        (
            "load-answer refused reason=weather\n",
            ["load-answer refused reason=weather"],
        ),
        ("load-answer\n", ["load-answer"]),
        # vtysh's own lines around the answer stay, in order
        (
            "% Unknown command: foo\nload-answer refused reason=validation line=2\n",
            ["Unknown command: foo", "validation failed at line 2"],
        ),
    ],
    ids=repr,
)
def test_load_said(output, names):
    assert R.load_said(output) == names


@pytest.mark.parametrize("code", LOAD_CODES, ids=repr)
def test_run_reload_names_what_the_load_said(code):
    run = Run(code=code)
    run.run(ALL_STAGES)
    if code == 0:
        return
    assert "refused by bgpd, zebra, mgmtd: commit failed" in run.said[0]


def log_args(tmp_path, **kw):
    args = dict(
        reload=True,
        test=False,
        stdout=False,
        logfmt=False,
        logfile=str(tmp_path / "log" / "frr-reload.log"),
        debug=False,
        log_level="info",
    )
    args.update(kw)
    return type("Args", (), args)


def logged(args):
    for handler in R.log.handlers:
        handler.flush()
    if args.reload and not args.stdout:
        with open(args.logfile, encoding="utf-8") as f:
            return f.read()
    return ""


@pytest.mark.parametrize(
    "kw",
    [
        dict(),
        dict(stdout=True),
        dict(reload=False, test=True),
        dict(reload=False, test=True, stdout=True),
        dict(logfmt=True),
    ],
    ids=repr,
)
def test_an_end_is_said_once(tmp_path, capsys, kw):
    "The operator reads an end once, the log file keeps it once."
    args = log_args(tmp_path, **kw)
    R.setup_logging(args)
    R.say("the reload ended")
    R.log.error("an error that is not an end")
    out, err = capsys.readouterr()
    assert (out + err).count("the reload ended") == 1
    assert err.count("the reload ended") == 1
    assert (out + err).count("an error that is not an end") == 1
    if args.reload and not args.stdout:
        text = logged(args)
        assert text.count("the reload ended") == 1
        assert text.count("an error that is not an end") == 1


def test_a_warning_said_is_logged_as_a_warning(tmp_path, capsys):
    args = log_args(tmp_path)
    R.setup_logging(args)
    R.say("reloads the text of bgpd alone", R.logging.WARNING)
    out, err = capsys.readouterr()
    assert err == "reloads the text of bgpd alone\n" and out == ""
    assert "WARNING" in logged(args)


#
# How the reload reads a vtysh -f that ended early
#


@pytest.mark.parametrize(
    "stderr, stop",
    [
        ("", (None, False)),
        ("line 7: % Unknown command[4]: foo\n", (None, False)),
        ("line 5: exit ends the read, the lines behind it are not read\n", (5, False)),
        (
            "% Could not read the configuration file after line 9: Input/output error\n",
            (9, False),
        ),
        (
            "line 3: % zebra went away, the configuration ends at: no evpn mh x\n",
            (2, True),
        ),
        (
            "% zebra went away, the configuration ends at: XFRR_end_configuration\n",
            (None, True),
        ),
        (
            "% staticd went away, the configuration ends at: configure terminal\n"
            "% The configuration of /tmp/x did not begin, nothing of it is sent\n",
            (0, True),
        ),
        (
            "line 4: exit ends the read, the lines behind it are not read\n"
            "line 2: % ospfd went away, the configuration ends at: router ospf\n",
            (1, True),
        ),
    ],
)
def test_read_stop(stderr, stop):
    """Every way vtysh ends a file's read early, read at one place: the
    last line it read whole (None when it read to the end) and whether a
    recipient was lost, which leaves every line of the file unknown."""
    assert R.get_read_stop(stderr) == stop


@pytest.fixture
def quiet_log(monkeypatch):
    "The reload's log without the handlers an earlier case left behind."
    monkeypatch.setattr(R.log, "handlers", [])
    monkeypatch.setattr(R.log, "propagate", False)


class LoadedDaemon:
    """A vtysh to a daemon whose configuration is the set of lines it
    holds. A file's lines take effect at its end, as in a batch, or each
    at once; the daemon goes away once, at the first line lose_at of a
    file: what the file applied before it is lost with a batch. A command
    of its own (`vtysh -c`) takes effect at once, or fails with
    retry_fails."""

    def __init__(self, held, lose_at, batched, retry_fails=False):
        self.config = set(held)
        self.known = set(held)
        self.lose_at = lose_at
        self.batched = batched
        self.retry_fails = retry_fails

    def apply(self, config, line):
        text = line.strip()
        if text.startswith("no ") and text[3:] in self.known:
            config.discard(text[3:])
        elif text in self.known:
            config.add(text)

    def exec_file(self, filename):
        with open(filename) as f:
            lines = f.read().splitlines()
        config = set(self.config)
        for n, line in enumerate(lines, 1):
            if self.lose_at is not None and line.strip() == self.lose_at:
                self.lose_at = None
                if not self.batched:
                    self.config = config
                raise R.VtyshException(
                    "vtysh (exec file) exited with status 13",
                    stderr="line %d: %% zebra went away, the configuration ends at: %s\n"
                    "Configuration file[%s] processing failure: 13\n"
                    % (n, line, filename),
                    stdout="",
                )
            self.apply(config, line)
        self.config = config

    def __call__(self, args, *rest, **kw):
        assert args[0] == "configure", args
        if self.retry_fails:
            raise R.VtyshException("% Unknown command", stderr="", stdout="")
        for line in args[1:]:
            self.apply(self.config, line)
        return ""


# two entries of each kind of delete a reload runs through a file, and the
# lines they hold in running
DELETES = {
    "lines": (
        [
            (("evpn mh mac-holdtime 1580",), None),
            (("evpn mh neigh-holdtime 1590",), None),
        ],
        ["evpn mh mac-holdtime 1580", "evpn mh neigh-holdtime 1590"],
    ),
    "batch": (
        [(("route-map A permit 10",), None), (("route-map B permit 10",), None)],
        ["route-map A permit 10", "route-map B permit 10"],
    ),
    "entries": (
        [(("interface a",), None), (("interface b",), None)],
        ["interface a", "interface b"],
    ),
}


def first_line(entry, delete):
    return R.lines_to_config(entry[0], entry[1], delete)[0].strip()


@pytest.mark.parametrize("batched", [True, False])
@pytest.mark.parametrize("lost", [0, 1])
def test_delete_lines_lost_recipient_is_an_interrupted_delivery(
    tmp_path, quiet_log, batched, lost
):
    """Two deletes in one file, the daemon lost at one of them, the retry
    by a command of its own succeeds: both deletes are applied and the
    deletes succeed. A delete before the loss may have waited in a batch
    the lost connection took with it."""
    entries, held = DELETES["lines"]
    daemon = LoadedDaemon(held, first_line(entries[lost], True), batched)
    assert R.exec_delete_lines(daemon, str(tmp_path), entries)
    assert daemon.config == set(), daemon.config


@pytest.mark.parametrize("batched", [True, False])
@pytest.mark.parametrize("lost", [0, 1])
def test_delete_lines_lost_recipient_retry_fails(tmp_path, quiet_log, batched, lost):
    "The same with every retry refused: the deletes fail."
    entries, held = DELETES["lines"]
    daemon = LoadedDaemon(
        held, first_line(entries[lost], True), batched, retry_fails=True
    )
    assert not R.exec_delete_lines(daemon, str(tmp_path), entries)


class Newconf:
    def get_lines(self):
        return []


@pytest.mark.parametrize("kind", sorted(DELETES) + ["adds"])
@pytest.mark.parametrize("batched", [True, False])
@pytest.mark.parametrize("lost", [0, 1, None])
@pytest.mark.parametrize("retry_fails", [False, True])
def test_apply_text_never_succeeds_with_lines_unapplied(
    tmp_path, monkeypatch, quiet_log, kind, batched, lost, retry_fails
):
    """Every part of a reload that runs a file, its daemon lost at the
    first or the second of two lines or not at all, the retry taken or
    refused: the text either ends applied or its part is named failed.
    With the retry taken, the deletes end applied and succeed."""
    if kind == "adds":
        entries, held = DELETES["lines"]
        daemon = LoadedDaemon([], None, batched, retry_fails)
        daemon.known = set(held)
        delta, want = (entries, []), set(held)
    else:
        entries, held = DELETES[kind]
        daemon = LoadedDaemon(held, None, batched, retry_fails)
        delta, want = ([], entries), set()
    if lost is not None:
        daemon.lose_at = first_line(entries[lost], kind != "adds")
    monkeypatch.setattr(R, "load_running", lambda vtysh, args: Newconf())
    monkeypatch.setattr(R, "compare_context_objects", lambda new, running: ([], []))
    args = type("Args", (), {"rundir": str(tmp_path)})()
    failed = R.apply_text(None, daemon, args, Newconf(), delta)
    assert failed or daemon.config == want, (failed, daemon.config)
    if kind != "adds" and not retry_fails:
        assert failed == [] and daemon.config == want, (failed, daemon.config)
