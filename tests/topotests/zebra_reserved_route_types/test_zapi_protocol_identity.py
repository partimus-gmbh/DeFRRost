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

import ipaddress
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
ROUTE_SHARP = 24
RESERVED = [5, 6, 12, 13, 18, 19, 20, 21, 22, 23]

# Identities that are not the one of an LDP session with instance 0.
OTHER_IDENTITIES = {
    "reserved-protocol": (18, 0),
    "other-protocol": (ROUTE_SHARP, 0),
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
    # a retired number leaves a gap: the entry after it names its value
    numbers = {}
    number = -1
    for entry in (entry.strip() for entry in body.split(",") if entry.strip()):
        match = re.fullmatch(r"(ZEBRA_\w+)(?:\s*=\s*(\d+))?", entry)
        assert match, entry
        number = int(match.group(2)) if match.group(2) else number + 1
        numbers[match.group(1)] = number
    return version, numbers


def send(command, body):
    "A script step that sends one message"
    return ["send", zapi_numbers()[1]["ZEBRA_" + command], body.hex()]


def recv(command, seconds=20):
    "A script step that waits for one message of the command"
    return ["recv", zapi_numbers()[1]["ZEBRA_" + command], seconds]


def hello(proto, instance=0, session_id=0, synchronous=False):
    "The identity of a session and whether it is synchronous"
    body = struct.pack("!BHIB", proto, instance, session_id, 1 if synchronous else 0)
    return send("HELLO", body)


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


# MPLS labels: a label message with a FEC names the route type and the
# instance of the route that gets the labels. zebra refuses a message
# whose route type names no route type before it reaches the label
# queue. A FEC without a route changes nothing in the route table.

LSP_LDP = 2
ZAPI_LABELS_FTN = 0x01
ZAPI_MESSAGE_NEXTHOP = 0x01
ZAPI_NEXTHOP_FLAG_LABEL = 0x02
NEXTHOP_TYPE_IPV4 = 2
SAFI_UNICAST = 1
AF_INET = 2
GATEWAY = "10.1.1.1"


def prefix_bytes(prefix):
    "Prefix length and the address bytes it covers"
    net = ipaddress.ip_network(prefix)
    return (
        struct.pack("!B", net.prefixlen)
        + net.network_address.packed[: (net.prefixlen + 7) // 8]
    )


def nexthop(out_label=None):
    "An IPv4 nexthop in the default VRF, with one label when given"
    flags = ZAPI_NEXTHOP_FLAG_LABEL if out_label else 0
    body = struct.pack("!IBB", 0, NEXTHOP_TYPE_IPV4, flags)
    body += ipaddress.ip_address(GATEWAY).packed + struct.pack("!I", 0)
    if out_label:
        # zebra reads the label stack in host byte order
        body += struct.pack("!BB", 1, LSP_LDP) + struct.pack("=I", out_label)
    return body


def route_add(route_type, prefix, instance=0):
    "A unicast route through the gateway"
    body = struct.pack(
        "!BHIIB", route_type, instance, 0, ZAPI_MESSAGE_NEXTHOP, SAFI_UNICAST
    )
    body += struct.pack("!B", AF_INET) + prefix_bytes(prefix)
    body += struct.pack("!H", 1) + nexthop()
    return send("ROUTE_ADD", body)


def labels(command, local_label, fec=None, out_label=None):
    """
    A label message of LDP. fec is (prefix, route type) or (prefix, route
    type, instance). Without an out label the message has no nexthop.
    """
    body = struct.pack("!BBI", ZAPI_LABELS_FTN if fec else 0, LSP_LDP, local_label)
    if fec:
        body += struct.pack("!H", AF_INET) + prefix_bytes(fec[0])
        body += struct.pack("!BH", fec[1], fec[2] if len(fec) > 2 else 0)
    if out_label:
        body += struct.pack("!H", 1) + nexthop(out_label)
    else:
        body += struct.pack("!H", 0)
    return send(command, body)


def require_mpls(r1):
    "zebra handles label messages only when the kernel has MPLS"
    if "ok" not in r1.cmd("test -d /proc/sys/net/mpls && echo ok"):
        pytest.skip("no MPLS in the kernel")


def lsp_labels(r1):
    "The incoming labels of the LSP table"
    return sorted(
        int(label) for label in json.loads(r1.vtysh_cmd("show mpls table json"))
    )


def wait_for_lsp(r1, label):
    "The marker LSP shows that the label messages before it were handled"
    _, result = topotest.run_and_expect(
        lambda: label in lsp_labels(r1), True, count=30, wait=1
    )
    assert result, "zebra did not install the marker LSP {}".format(label)


def label_subqueue_total(r1):
    "How many entries the label subqueue of the meta queue has seen"
    output = json.loads(r1.vtysh_cmd("show zebra metaq json"))
    for subqueue in output["subqueues"]:
        if "Early Label Handling" in subqueue.values():
            totals = [
                value for key, value in subqueue.items() if key.lower() == "total"
            ]
            assert len(totals) == 1, subqueue
            return int(totals[0])
    assert False, "no label subqueue in {}".format(output)
    return None


def memory_count(r1, name):
    "The current allocations of a memory type of zebra"

    def search(node):
        if isinstance(node, dict):
            if node.get("name") == name:
                return node["currentAllocations"]
            node = list(node.values())
        if isinstance(node, list):
            for child in node:
                found = search(child)
                if found is not None:
                    return found
        return None

    output = json.loads(r1.vtysh_cmd("show memory json", daemon="zebra"))
    return search(output) or 0


def route_labels(r1, prefix):
    "The label stacks of the nexthops of the route, None without a route"
    output = json.loads(r1.vtysh_cmd("show ip route {} json".format(prefix)))
    if prefix not in output:
        return None
    return [nexthop.get("labels") for nexthop in output[prefix][0]["nexthops"]]


def test_ftn_reserved_route_type_refused():
    "A label message with a FEC of a reserved route type installs no LSP"
    r1 = get_r1()
    require_mpls(r1)
    total_before = label_subqueue_total(r1)

    steps = [hello(ROUTE_LDP)]
    for num in RESERVED:
        fec = ("192.0.2.{}/32".format(num), num)
        steps.append(labels("MPLS_LABELS_ADD", 1000 + num, fec, 2000 + num))
    steps.append(labels("MPLS_LABELS_ADD", 1100, None, 2100))
    run_session(r1, steps, hold=True)
    wait_for_lsp(r1, 1100)

    installed = [1000 + num for num in RESERVED if 1000 + num in lsp_labels(r1)]
    assert not installed, "LSPs of a reserved route type: {}".format(installed)

    total = label_subqueue_total(r1)
    assert (
        total == total_before + 1
    ), "the label subqueue saw {} entries, expected the marker only".format(
        total - total_before
    )


def test_ftn_valid_route_type():
    "A label message with the FEC of an LDP route labels that route"
    r1 = get_r1()
    require_mpls(r1)
    prefix = "198.51.100.17/32"

    run_session(
        r1,
        [
            hello(ROUTE_LDP),
            route_add(ROUTE_LDP, prefix),
            labels("MPLS_LABELS_ADD", 1200, (prefix, ROUTE_LDP), 2200),
        ],
        hold=True,
    )
    _, result = topotest.run_and_expect(
        partial(route_labels, r1, prefix), [[2200]], count=30, wait=1
    )
    assert result == [[2200]], "labels of the route: {}".format(result)
    assert 1200 in lsp_labels(r1)


def test_ftn_absent_route_keeps_route_table():
    "A FEC without a route adds no node to the route table"
    r1 = get_r1()
    require_mpls(r1)
    nodes_before = memory_count(r1, "Route node")
    assert nodes_before > 0

    run_session(
        r1,
        [
            hello(ROUTE_LDP),
            labels("MPLS_LABELS_DELETE", 1300, ("203.0.113.1/32", ROUTE_LDP)),
            labels("MPLS_LABELS_ADD", 1301, ("203.0.113.2/32", ROUTE_LDP), 2301),
            labels("MPLS_LABELS_REPLACE", 1302, ("203.0.113.3/32", ROUTE_LDP), 2302),
            labels("MPLS_LABELS_ADD", 1310, None, 2310),
        ],
        hold=True,
    )
    wait_for_lsp(r1, 1310)

    nodes = memory_count(r1, "Route node")
    assert (
        nodes == nodes_before
    ), "route nodes: {} before the label messages, {} after".format(nodes_before, nodes)


def test_ftn_route_node_released():
    "A labelled route that goes away leaves no node in the route table"
    r1 = get_r1()
    require_mpls(r1)
    prefix = "198.51.100.18/32"
    nodes_before = memory_count(r1, "Route node")

    session_number = len(sessions)
    run_session(
        r1,
        [
            hello(ROUTE_SHARP),
            route_add(ROUTE_SHARP, prefix),
            labels("MPLS_LABELS_ADD", 1400, (prefix, ROUTE_SHARP), 2400),
            labels("MPLS_LABELS_DELETE", 1400, (prefix, ROUTE_SHARP)),
            labels("MPLS_LABELS_ADD", 1410, None, 2410),
        ],
        hold=True,
    )
    wait_for_lsp(r1, 1410)
    assert route_labels(r1, prefix) is not None, "the route is not in the RIB"

    # zebra removes the routes of a session that ends.
    session = sessions.pop(session_number)
    session.terminate()
    session.wait()

    def check():
        if route_labels(r1, prefix) is not None:
            return "the route is still in the RIB"
        nodes = memory_count(r1, "Route node")
        if nodes != nodes_before:
            return "route nodes: {} before the route, {} after".format(
                nodes_before, nodes
            )
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


# The FEC of a label message names its route by prefix, route type and a
# 16 bit instance. A message that removes the labels of a FEC touches
# the route of exactly that instance.


def labelled_instance_route(r1, prefix, local_label, out_label):
    "An LDP route of instance 1 that got its label through its FEC"
    run_session(
        r1,
        [
            hello(ROUTE_LDP),
            route_add(ROUTE_LDP, prefix, instance=1),
            labels("MPLS_LABELS_ADD", local_label, (prefix, ROUTE_LDP, 1), out_label),
        ],
        hold=True,
    )
    _, result = topotest.run_and_expect(
        partial(route_labels, r1, prefix), [[out_label]], count=30, wait=1
    )
    assert result == [[out_label]], "labels of the route: {}".format(result)


def ftn_uninstall(r1, prefix, instance, local_label, marker):
    """
    Remove the labels of the FEC with this instance. The local label has
    no LSP, the marker LSP shows that zebra handled the message.
    """
    run_session(
        r1,
        [
            hello(ROUTE_LDP),
            labels("MPLS_LABELS_DELETE", local_label, (prefix, ROUTE_LDP, instance)),
            labels("MPLS_LABELS_ADD", marker, None, marker + 1000),
        ],
        hold=True,
    )
    wait_for_lsp(r1, marker)


def test_ftn_uninstall_other_instance_keeps_labels():
    "Instance 257 is not instance 1: the route of instance 1 keeps its labels"
    r1 = get_r1()
    require_mpls(r1)
    prefix = "198.51.100.19/32"

    labelled_instance_route(r1, prefix, 1500, 2500)
    ftn_uninstall(r1, prefix, 257, 1501, 1510)

    result = route_labels(r1, prefix)
    assert result == [
        [2500]
    ], "labels of the instance 1 route after an uninstall for instance 257: {}".format(
        result
    )


def test_ftn_uninstall_same_instance_removes_labels():
    "An uninstall for instance 1 removes the labels of the instance 1 route"
    r1 = get_r1()
    require_mpls(r1)
    prefix = "198.51.100.20/32"

    labelled_instance_route(r1, prefix, 1600, 2600)
    ftn_uninstall(r1, prefix, 1, 1601, 1610)

    _, result = topotest.run_and_expect(
        partial(route_labels, r1, prefix), [None], count=30, wait=1
    )
    assert result == [None], "labels of the route after its uninstall: {}".format(
        result
    )


# Opaque registrations: a registration names the protocol, instance and
# session of the client that wants the messages of a type, or that wants
# to hear about such a client. zebra stores no registration for a
# protocol that names no route type and announces none.

SUBSCRIBER = (ROUTE_SHARP, 0, 0)
PRODUCER = (ROUTE_LDP, 0, 0)
OPAQUE_MEMORY = "ZAPI Opaque Information"


def opaque_register(command, msg_type, identity):
    "A registration or its removal for the messages of a type"
    return send(command, struct.pack("!IBHI", msg_type, *identity))


def opaque_notify(reg, msg_type, identity):
    "A request to hear about the registrations of a type, or its removal"
    body = struct.pack("!BBIBHI", 1, 1 if reg else 0, msg_type, *identity)
    return send("OPAQUE_NOTIFY", body)


def notification(result, what):
    "(registered, type, protocol, instance, session) of a notification"
    assert "body" in result, "{}: {}".format(what, result["error"])
    request, reg, msg_type, proto, instance, session = struct.unpack(
        "!BBIBHI", bytes.fromhex(result["body"])
    )
    assert request == 0, what
    return (bool(reg), msg_type, proto, instance, session)


def subscriber_sync():
    """
    Steps that end a session of the subscriber: zebra drops what it has
    not read from a session that closes, and the answer to a request
    shows that it read the messages before.
    """
    return [get_chunk(ROUTE_SHARP, 0, 0, 1), recv("GET_LABEL_CHUNK")]


def wait_for_opaque_memory(r1, expected, what):
    "The registrations are gone when their memory is"
    _, result = topotest.run_and_expect(
        partial(memory_count, r1, OPAQUE_MEMORY), expected, count=30, wait=1
    )
    assert result == expected, "{}: {} allocations, expected {}".format(
        what, result, expected
    )


def test_opaque_registration_valid():
    "A producer and a subscriber: registration, notification and removal"
    r1 = get_r1()
    msg_type = 0x70000001
    before = memory_count(r1, OPAQUE_MEMORY)

    results = run_session(
        r1,
        [
            hello(ROUTE_SHARP),
            opaque_notify(True, msg_type, SUBSCRIBER),
            opaque_register("OPAQUE_REGISTER", msg_type, PRODUCER),
            recv("OPAQUE_NOTIFY"),
        ],
    )
    assert notification(results[0], "registration") == (True, msg_type) + PRODUCER
    # the type, the subscriber and the producer
    wait_for_opaque_memory(r1, before + 3, "after the registrations")

    run_session(
        r1,
        [
            hello(ROUTE_SHARP),
            opaque_register("OPAQUE_UNREGISTER", msg_type, PRODUCER),
            opaque_notify(False, msg_type, SUBSCRIBER),
        ]
        + subscriber_sync(),
    )
    wait_for_opaque_memory(r1, before, "after the removals")


def test_opaque_reserved_producer_refused():
    "A producer with a reserved protocol is not stored and not announced"
    r1 = get_r1()
    msg_type = 0x70000002
    before = memory_count(r1, OPAQUE_MEMORY)

    # A subscriber hears about a producer that registered before it. The
    # first notification must be the one of the LDP producer.
    steps = [hello(ROUTE_SHARP)]
    for num in RESERVED:
        steps.append(opaque_register("OPAQUE_REGISTER", msg_type, (num, 0, 0)))
    steps += [
        opaque_notify(True, msg_type, SUBSCRIBER),
        opaque_register("OPAQUE_REGISTER", msg_type, PRODUCER),
        recv("OPAQUE_NOTIFY"),
        opaque_register("OPAQUE_UNREGISTER", msg_type, PRODUCER),
        opaque_notify(False, msg_type, SUBSCRIBER),
    ]
    steps += subscriber_sync()
    results = run_session(r1, steps)
    assert (
        notification(results[0], "registration") == (True, msg_type) + PRODUCER
    ), "zebra announced a producer with a reserved protocol"
    wait_for_opaque_memory(r1, before, "after the removals")


def test_opaque_reserved_subscriber_refused():
    "A subscriber with a reserved protocol is not stored"
    r1 = get_r1()
    msg_type = 0x70000003
    before = memory_count(r1, OPAQUE_MEMORY)

    steps = [hello(ROUTE_SHARP)]
    for num in RESERVED:
        steps.append(opaque_notify(True, msg_type, (num, 0, 0)))
    steps += [
        opaque_notify(True, msg_type, SUBSCRIBER),
        opaque_register("OPAQUE_REGISTER", msg_type, PRODUCER),
        recv("OPAQUE_NOTIFY"),
        opaque_register("OPAQUE_UNREGISTER", msg_type, PRODUCER),
        opaque_notify(False, msg_type, SUBSCRIBER),
    ]
    steps += subscriber_sync()
    results = run_session(r1, steps)
    assert notification(results[0], "registration") == (True, msg_type) + PRODUCER
    wait_for_opaque_memory(r1, before, "after the removals")


# HELLO: the first HELLO of a session sets its identity and its mode. An
# asynchronous session then gets the capabilities and the VRFs, a
# synchronous one gets answers only and zebra keeps its routes when it
# ends. zebra refuses a HELLO whose protocol names no route type: the
# session keeps its identity and its mode and gets nothing for it.

REPLAY = ["CAPABILITIES", "VRF_ADD"]
HELLO_CASES = [(num, synchronous) for num in RESERVED for synchronous in (False, True)]
HELLO_IDS = [
    "{}-{}".format(num, "synchronous" if synchronous else "asynchronous")
    for num, synchronous in HELLO_CASES
]


def replayed(result):
    "The messages of the initial updates among the ones a recv step skipped"
    numbers = zapi_numbers()[1]
    return [name for name in REPLAY if numbers["ZEBRA_" + name] in result["skipped"]]


def zebra_sessions(r1, session_id):
    "The sessions with this session id: (protocol, instance, asynchronous)"
    output = json.loads(r1.vtysh_cmd("show zebra client json"))
    return [
        (proto, client.get("instance", 0), client["asynchronous"])
        for proto, clients in output.items()
        for client in clients
        if client["sessionId"] == session_id
    ]


def route_present(r1, prefix):
    "Whether the RIB has the route"
    return prefix in json.loads(r1.vtysh_cmd("show ip route {} json".format(prefix)))


def rib_queue_size(r1):
    "How many entries wait in the meta queue of the RIB"
    return json.loads(r1.vtysh_cmd("show zebra metaq json"))["currentSize"]


def end_session(r1, session_number, session_id):
    "End a held session and wait until zebra has dropped it"
    session = sessions.pop(session_number)
    session.terminate()
    session.wait()
    _, result = topotest.run_and_expect(
        partial(zebra_sessions, r1, session_id), [], count=30, wait=1
    )
    assert result == [], "zebra still has the session: {}".format(result)


def ldp_session(r1, session_id, prefix, synchronous=False, then=None, instance=0):
    """
    A held LDP session with one route. zebra handles the messages of a
    session in order, so the answer to a chunk request shows that the
    messages before it were handled, and the recv step tells what zebra
    sent before the answer. The steps of then follow, with a second
    chunk request. Returns the result of each request.
    """
    request = [get_chunk(ROUTE_LDP, instance, 0, 1), recv("GET_LABEL_CHUNK")]
    steps = [
        hello(ROUTE_LDP, instance, session_id, synchronous),
        route_add(ROUTE_LDP, prefix, instance),
    ] + request
    if then:
        steps += then + request
    results = run_session(r1, steps, hold=True)
    chunk_of(results[0], "request after the HELLO of the session")
    _, result = topotest.run_and_expect(
        partial(route_present, r1, prefix), True, count=30, wait=1
    )
    assert result, "the route of the session is not in the RIB"
    return results


def refused_hello_session(r1, group, num, synchronous, prefix):
    """
    An asynchronous LDP session that sends a second HELLO with a reserved
    protocol, another instance and another session id. Returns the
    session id and the result of the request after that HELLO. The
    group keeps the session ids of the tests apart.
    """
    session_id = 0x52000000 + group * 0x1000 + num * 2 + (1 if synchronous else 0)
    refused = hello(num, 7, session_id + 0x100, synchronous)
    results = ldp_session(r1, session_id, prefix, then=[refused])
    assert replayed(results[0]) == REPLAY, "the session got no initial updates"
    # Every caller needs the answer to the request behind the refused
    # HELLO. Only with it did zebra handle the HELLO, and only then is
    # what the recv step skipped all that zebra sent in between. zebra
    # gives a chunk to the identity of the session only.
    chunk_of(results[1], "request of LDP instance 0 after the refused HELLO")
    return session_id, results[1]


# zebra closes a daemon's sessions together: a session joins the open
# sessions of its protocol and instance with other session ids. Each case
# below has an instance of its own, so it knows which sessions share fate.


def test_hello_valid_asynchronous():
    "An asynchronous session gets the initial updates and loses its routes"
    r1 = get_r1()
    session_id = 0x51000001
    prefix = "198.51.100.31/32"
    session_number = len(sessions)

    results = ldp_session(r1, session_id, prefix, instance=11)
    assert replayed(results[0]) == REPLAY, "initial updates: {}".format(
        replayed(results[0])
    )
    assert zebra_sessions(r1, session_id) == [("ldp", 11, True)]

    end_session(r1, session_number, session_id)
    _, result = topotest.run_and_expect(
        partial(route_present, r1, prefix), False, count=30, wait=1
    )
    assert not result, "the route of the ended session is still in the RIB"


def test_hello_valid_synchronous():
    "A synchronous session alone gets answers only and zebra keeps its routes"
    r1 = get_r1()
    session_id = 0x51000002
    prefix = "198.51.100.32/32"
    session_number = len(sessions)

    results = ldp_session(r1, session_id, prefix, synchronous=True, instance=12)
    assert replayed(results[0]) == [], "initial updates: {}".format(
        replayed(results[0])
    )
    assert zebra_sessions(r1, session_id) == [("ldp", 12, False)]

    # zebra queues the removal of a session's routes while it drops the
    # session. With the queue empty a route that is still there was kept.
    end_session(r1, session_number, session_id)
    _, result = topotest.run_and_expect(
        partial(rib_queue_size, r1), 0, count=30, wait=1
    )
    assert result == 0, "the meta queue of the RIB holds {} entries".format(result)
    assert route_present(r1, prefix), "zebra removed the route of the session"


def test_hello_synchronous_end_closes_daemon():
    "The end of a synchronous session ends the asynchronous one and its routes"
    r1 = get_r1()
    async_id, async_prefix = 0x51000003, "198.51.100.33/32"
    sync_id, sync_prefix = 0x51000004, "198.51.100.34/32"

    ldp_session(r1, async_id, async_prefix, instance=13)
    sync_number = len(sessions)
    ldp_session(r1, sync_id, sync_prefix, synchronous=True, instance=13)
    assert zebra_sessions(r1, async_id) == [("ldp", 13, True)]
    assert zebra_sessions(r1, sync_id) == [("ldp", 13, False)]

    end_session(r1, sync_number, sync_id)
    _, result = topotest.run_and_expect(
        partial(zebra_sessions, r1, async_id), [], count=30, wait=1
    )
    assert result == [], "zebra kept the asynchronous session: {}".format(result)

    # The routes belong to the protocol and instance: the ones of the
    # synchronous session go with the asynchronous session.
    def routes_left():
        return [p for p in (async_prefix, sync_prefix) if route_present(r1, p)]

    _, result = topotest.run_and_expect(routes_left, [], count=30, wait=1)
    assert result == [], "routes of the closed sessions in the RIB: {}".format(result)


@pytest.mark.parametrize("num,synchronous", HELLO_CASES, ids=HELLO_IDS)
def test_hello_reserved_keeps_identity(num, synchronous):
    "After a refused HELLO the session still has its protocol and instance"
    r1 = get_r1()
    prefix = "198.51.100.{}/32".format(40 + num * 2 + (1 if synchronous else 0))

    session_id, _ = refused_hello_session(r1, 1, num, synchronous, prefix)
    identities = [found[:2] for found in zebra_sessions(r1, session_id)]
    assert identities == [("ldp", 0)], "the session is now: {}".format(identities)
    other = zebra_sessions(r1, session_id + 0x100)
    assert other == [], "a session has the session id of the refused HELLO"


@pytest.mark.parametrize("num,synchronous", HELLO_CASES, ids=HELLO_IDS)
def test_hello_reserved_gets_no_initial_updates(num, synchronous):
    "A refused HELLO gets no capabilities and no VRFs"
    r1 = get_r1()
    prefix = "198.51.100.{}/32".format(90 + num * 2 + (1 if synchronous else 0))

    _, result = refused_hello_session(r1, 2, num, synchronous, prefix)
    assert replayed(result) == [], "zebra answered the refused HELLO with {}".format(
        replayed(result)
    )


@pytest.mark.parametrize("num,synchronous", HELLO_CASES, ids=HELLO_IDS)
def test_hello_reserved_keeps_mode(num, synchronous):
    "After a refused HELLO the session is still asynchronous"
    r1 = get_r1()
    prefix = "198.51.100.{}/32".format(140 + num * 2 + (1 if synchronous else 0))

    session_id, _ = refused_hello_session(r1, 3, num, synchronous, prefix)
    modes = [found[2] for found in zebra_sessions(r1, session_id)]
    assert modes == [True], "asynchronous after the refused HELLO: {}".format(modes)


@pytest.mark.parametrize("num,synchronous", HELLO_CASES, ids=HELLO_IDS)
def test_hello_reserved_keeps_disconnect_cleanup(num, synchronous):
    "After a refused HELLO zebra still removes the routes of the ended session"
    r1 = get_r1()
    prefix = "198.51.100.{}/32".format(190 + num * 2 + (1 if synchronous else 0))
    session_number = len(sessions)

    session_id, _ = refused_hello_session(r1, 4, num, synchronous, prefix)
    # zebra queues the removal while it drops the session, so the route
    # may still show for a moment.
    end_session(r1, session_number, session_id)
    _, result = topotest.run_and_expect(
        partial(route_present, r1, prefix), False, count=30, wait=1
    )
    assert not result, "the route of the ended session is still in the RIB"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
