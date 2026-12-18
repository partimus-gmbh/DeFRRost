#!/usr/bin/env python
# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# March 4 2024, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2024, LabN Consulting, L.L.C.
#
"""
The send and accept lifetimes of the keys of a key chain of frr-key-chain:
mgmtd's state of each key follows them.
"""

import json

import pytest
from lib import key_chain_config
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1", "r2")}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for router in router_list.values():
        router.load_frr_config()

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


DIR_SEND = 0
DIR_ACCEPT = 1


def is_key_active(router, keychain, keyid, direction):
    dstr = "send" if direction == DIR_SEND else "accept"
    node = f"{dstr}-active"
    output = router.net.cmd_raises(
        "vtysh -c 'show mgmt get-data "
        f'/frr-key-chain:key-chains/key-chain[name="{keychain}"]'
        f'/key[id="{keyid}"]/{node} json'
        "'"
    )
    jd = json.loads(output)
    return jd["frr-key-chain:key-chains"]["key-chain"][0]["key"][0][node]


def key(router, keyid, **leaves):
    "Commit leaves of key keyid of chain kc."
    key_chain_config.commit(router, key_chain_config.key("kc", keyid, **leaves))


def test_send_accept(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    key(r1, 1, algorithm="hmac-sha-256", string="theSecret")
    assert is_key_active(r1, "kc", 1, DIR_SEND)
    assert is_key_active(r1, "kc", 1, DIR_ACCEPT)

    since_2024 = ("2024-01-01T00:00:00+00:00", None)
    key(r1, 1, send=since_2024, accept=since_2024)
    assert is_key_active(r1, "kc", 1, DIR_SEND)
    assert is_key_active(r1, "kc", 1, DIR_ACCEPT)

    since_2035 = ("2035-01-01T00:00:00+00:00", None)
    key(r1, 1, send=since_2035, accept=since_2035)
    assert not is_key_active(r1, "kc", 1, DIR_SEND)
    assert not is_key_active(r1, "kc", 1, DIR_ACCEPT)

    secs_in_10_years = 60 * 60 * 24 * 365 * 10
    ten_years = ("2024-01-01T00:00:00+00:00", "duration", secs_in_10_years)
    key(
        r1,
        2,
        algorithm="hmac-sha-256",
        string="theSecret",
        send=ten_years,
        accept=ten_years,
    )
    assert is_key_active(r1, "kc", 2, DIR_SEND)
    assert is_key_active(r1, "kc", 2, DIR_ACCEPT)

    ten_seconds = ("2000-01-01T00:00:00+00:00", "duration", 10)
    key(r1, 2, send=ten_seconds, accept=ten_seconds)
    assert not is_key_active(r1, "kc", 2, DIR_SEND)
    assert not is_key_active(r1, "kc", 2, DIR_ACCEPT)

    span = ("2024-01-01T00:00:00+00:00", "2034-12-31T23:59:59+00:00")
    key(r1, 3, algorithm="hmac-sha-256", string="theSecret", send=span, accept=span)
    assert is_key_active(r1, "kc", 3, DIR_SEND)
    assert is_key_active(r1, "kc", 3, DIR_ACCEPT)

    later = ("2035-12-01T00:00:00+00:00", "2036-12-31T23:59:59+00:00")
    key(r1, 3, send=later, accept=later)
    assert not is_key_active(r1, "kc", 3, DIR_SEND)
    assert not is_key_active(r1, "kc", 3, DIR_ACCEPT)
