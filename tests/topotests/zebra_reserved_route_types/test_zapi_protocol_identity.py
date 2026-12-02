#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The protocol, instance and route type numbers that a ZAPI message
carries next to the identity of its session. zebra refuses a message
whose numbers name no route type or are not the ones of the session,
changes no state for it and keeps running. Each group of tests below
states its rule.
"""

import json
import os
import re
import struct
import subprocess
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

ZCLIENT_H = os.path.join(CWD, "../../../lib/zclient.h")
ZAPI_SOCKET = "/var/run/frr/zserv.api"

ROUTE_LDP = 17
ROUTE_BABEL = 23
RESERVED = [18, 19, 20, 21, 22]

# Identities that are not the one of an LDP session with instance 0.
OTHER_IDENTITIES = {
    "reserved-protocol": (18, 0),
    "other-protocol": (ROUTE_BABEL, 0),
    "other-instance": (ROUTE_LDP, 5),
}

sessions = []


def build_topo(tgen):
    "Build single router topology"
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    "Set up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    "Tear down the pytest environment"
    for session in sessions:
        session.terminate()
        session.wait()
    tgen = get_topogen()
    tgen.stop_topology()


def get_r1():
    "The router, the test is skipped after an earlier failure"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def zapi_numbers():
    "The ZAPI version and the command numbers of this tree by name"
    with open(ZCLIENT_H, encoding="utf-8") as header:
        text = header.read()
    version = int(re.search(r"#define ZSERV_VERSION\s+(\d+)", text).group(1))
    enum = re.search(r"typedef enum \{(.*?)\} zebra_message_types_t;", text, re.S)
    body = re.sub(r"/\*.*?\*/", "", enum.group(1), flags=re.S)
    names = [name.strip() for name in body.split(",") if name.strip()]
    assert all(re.fullmatch(r"ZEBRA_\w+", name) for name in names), names
    return version, {name: number for number, name in enumerate(names)}


def send(command, body):
    "A script step that sends one message"
    return ["send", zapi_numbers()[1]["ZEBRA_" + command], body.hex()]


def recv(command, seconds=20):
    "A script step that waits for one message of the command"
    return ["recv", zapi_numbers()[1]["ZEBRA_" + command], seconds]


def hello(proto):
    "proto, instance 0, session id 0, not synchronous"
    return send("HELLO", struct.pack("!BHIB", proto, 0, 0, 0))


def run_session(r1, steps, hold=False):
    """
    Run a script in a ZAPI session of its own and return the result of
    each recv step. A held session stays open until the module ends.
    """
    script = json.dumps({"steps": steps, "hold": hold})
    cmd = [
        sys.executable,
        os.path.join(CWD, "zapi_script_client.py"),
        ZAPI_SOCKET,
        str(zapi_numbers()[0]),
        script,
    ]
    session = r1.popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if hold:
        sessions.append(session)
        line = session.stdout.readline()
    else:
        line, errors = session.communicate()
        assert session.returncode == 0, "the ZAPI client failed: {}".format(errors)
    if isinstance(line, bytes):
        line = line.decode()
    assert line.strip(), "the ZAPI client printed no result"
    return json.loads(line)


# Label chunks: a request or a release names a protocol and an instance.
# When they are not the ones of the session, zebra allocates and releases
# nothing. A request gets the answer of a failed allocation.


def get_chunk(proto, instance, keep, size):
    "A label chunk request with any base"
    body = struct.pack("!BHBII", proto, instance, keep, size, 0)
    return send("GET_LABEL_CHUNK", body)


def release_chunk(proto, instance, chunk):
    "A label chunk release"
    body = struct.pack("!BHII", proto, instance, chunk[0], chunk[1])
    return send("RELEASE_LABEL_CHUNK", body)


def chunk_of(result, what):
    "The (start, end) of a label chunk response that assigned a chunk"
    assert "body" in result, "{}: {}".format(what, result["error"])
    body = bytes.fromhex(result["body"])
    assert len(body) == 12, "{}: zebra assigned no chunk".format(what)
    _, _, _, start, end = struct.unpack("!BHBII", body)
    return (start, end)


def ldp_chunks(r1):
    "The label chunks that LDP owns"
    output = json.loads(r1.vtysh_cmd("show debugging label-table json"))
    return sorted(
        (chunk["start"], chunk["end"])
        for chunk in output["chunks"]
        if chunk["protocol"] == "ldp"
    )


def release_ldp_chunks(r1):
    "Release every chunk of LDP with the identity of the session"
    steps = [hello(ROUTE_LDP)]
    steps += [release_chunk(ROUTE_LDP, 0, chunk) for chunk in ldp_chunks(r1)]
    run_session(r1, steps + [get_chunk(ROUTE_LDP, 0, 0, 1), recv("GET_LABEL_CHUNK")])
    _, result = topotest.run_and_expect(partial(ldp_chunks, r1), [], count=30, wait=1)
    assert result == [], "label chunks of LDP are left: {}".format(result)


def test_label_chunk_matching_identity():
    "Request and release with the identity of the session work"
    r1 = get_r1()

    results = run_session(
        r1,
        [
            hello(ROUTE_LDP),
            get_chunk(ROUTE_LDP, 0, 1, 4),
            recv("GET_LABEL_CHUNK"),
            get_chunk(ROUTE_LDP, 0, 1, 4),
            recv("GET_LABEL_CHUNK"),
        ],
    )
    first = chunk_of(results[0], "first request")
    second = chunk_of(results[1], "second request")
    assert ldp_chunks(r1) == sorted([first, second])

    # zebra handles the messages of one session in order: the answer to
    # the last request shows that the release before it was handled.
    results = run_session(
        r1,
        [
            hello(ROUTE_LDP),
            release_chunk(ROUTE_LDP, 0, first),
            get_chunk(ROUTE_LDP, 0, 1, 8),
            recv("GET_LABEL_CHUNK"),
        ],
    )
    third = chunk_of(results[0], "request after the release")
    assert ldp_chunks(r1) == sorted([second, third]), "the chunk was not released"

    release_ldp_chunks(r1)


@pytest.mark.parametrize("identity", OTHER_IDENTITIES.keys())
def test_label_chunk_get_refused(identity):
    "A request with another identity gets the failure answer and no chunk"
    r1 = get_r1()
    proto, instance = OTHER_IDENTITIES[identity]

    results = run_session(
        r1,
        [
            hello(ROUTE_LDP),
            get_chunk(ROUTE_LDP, 0, 1, 4),
            recv("GET_LABEL_CHUNK"),
            get_chunk(proto, instance, 1, 4),
            recv("GET_LABEL_CHUNK"),
            get_chunk(ROUTE_LDP, 0, 1, 4),
            recv("GET_LABEL_CHUNK"),
        ],
    )
    first = chunk_of(results[0], "request before the refused one")

    refused = results[1]
    assert "body" in refused, "zebra gave no answer to the request: {}".format(
        refused["error"]
    )
    answer = bytes.fromhex(refused["body"])
    assert struct.unpack("!BH", answer) == (
        ROUTE_LDP,
        0,
    ), "the answer is not the failure answer of the session: {}".format(answer.hex())

    last = chunk_of(results[2], "request after the refused one")
    assert ldp_chunks(r1) == sorted(
        [first, last]
    ), "a chunk was assigned for the refused request"

    release_ldp_chunks(r1)


@pytest.mark.parametrize("identity", OTHER_IDENTITIES.keys())
def test_label_chunk_release_refused(identity):
    "A release with another identity releases nothing"
    r1 = get_r1()
    proto, instance = OTHER_IDENTITIES[identity]

    results = run_session(
        r1,
        [
            hello(ROUTE_LDP),
            get_chunk(ROUTE_LDP, 0, 1, 4),
            recv("GET_LABEL_CHUNK"),
        ],
    )
    first = chunk_of(results[0], "request before the release")

    results = run_session(
        r1,
        [
            hello(ROUTE_LDP),
            release_chunk(proto, instance, first),
            get_chunk(ROUTE_LDP, 0, 1, 8),
            recv("GET_LABEL_CHUNK"),
        ],
    )
    last = chunk_of(results[0], "request after the refused release")
    assert ldp_chunks(r1) == sorted(
        [first, last]
    ), "the refused release changed the chunks"

    release_ldp_chunks(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
