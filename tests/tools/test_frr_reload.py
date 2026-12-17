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
