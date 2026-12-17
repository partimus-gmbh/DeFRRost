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

# mgmtd/mgmt_be_adapter.c, be_adapter_init_state()
IN_SYNC = ["sent", "none", "not subscribed"]
NOT_IN_SYNC = ["held", "not in sync", "sending"]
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


def test_parse_backend_sync_no_adapter_is_in_sync():
    sync = frr_reload.parse_backend_sync(status([]))
    assert sync.error is None and sync.waiting == []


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
    ]
    assert named == RESULTS


@pytest.mark.parametrize("row", sorted(STAGE_ROWS), ids=repr)
def test_stage_decision_every_row(row):
    end, text, write, words = STAGE_ROWS[row]
    decision = R.stage_decision(row[0], row[1], NAMES)
    assert (decision.end, decision.text, decision.write) == (end, text, write)
    if end is None or end == 0:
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

    def __init__(self, texts):
        self.texts = texts
        self.t = 0
        self.polls = []

    def now(self):
        return self.t

    def sleep(self, seconds):
        assert seconds > 0, seconds
        self.t += seconds

    def poll(self):
        self.polls.append(self.t)
        return self.texts[min(len(self.polls), len(self.texts)) - 1]

    def wait(self, **bounds):
        return R.wait_backends_in_sync(self.poll, self.now, self.sleep, **bounds)


SYNCED = status(adapters_of(["sent", "none", "not subscribed"]))
BOUNDS = {"bound": 10, "interval": 1}


def waiting(state):
    return status(adapters_of(["sent", state]))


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
        ]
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
REFUSED = ["mgmtd"] + [d for d in CLIENTS if d != "sharpd"]
NOT_DAEMONS = ["ripd", "babeld", "eigrpd", "watchfrr", "vtysh", "bogus", "all"]


def test_daemon_option_none():
    assert R.daemon_option_refusal("", CLIENTS) is None


def test_daemon_option_kept_for_sharpd():
    assert "sharpd" in CLIENTS
    assert list(R.DAEMON_OPTION_KEPT) == ["sharpd"]
    assert R.daemon_option_refusal("sharpd", CLIENTS) is None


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
    assert R.daemon_option_refusal("sharpd", clients) is None
