#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Route type numbers 5, 6, 12, 13 and 18 to 23 are reserved: they belonged
to route types that were removed and name no route type any more.

- A ZAPI client that adds routes with a reserved number gets none of them
  into the RIB, and the routes it sends afterwards are still processed.
  LDP (17) and SHARP (24) are the controls.
- The per protocol route-map displays have a row for every route type and
  none for a reserved number.
"""

import json
import os
import re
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

CONTROLS = {"192.0.2.17/32": "ldp", "192.0.2.24/32": "sharp"}
RESERVED_PREFIXES = {"192.0.2.{}/32".format(num): num for num in RESERVED}
MARKER = "192.0.2.100/32"

clients = []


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
    for client in clients:
        client.terminate()
        client.wait()
    tgen = get_topogen()
    tgen.stop_topology()


def zapi_numbers():
    "The ZAPI version and the HELLO and ROUTE_ADD commands of this tree"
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
    return version, numbers["ZEBRA_HELLO"], numbers["ZEBRA_ROUTE_ADD"]


def start_client(r1, proto, routes):
    "Start a ZAPI client that adds the (type, prefix) routes in order"
    version, hello_cmd, route_add_cmd = zapi_numbers()
    cmd = [
        sys.executable,
        os.path.join(CWD, "zapi_raw_client.py"),
        ZAPI_SOCKET,
        str(version),
        str(hello_cmd),
        str(route_add_cmd),
        str(proto),
    ] + ["{}:{}".format(route_type, prefix) for route_type, prefix in routes]
    clients.append(r1.popen(cmd))


def rib(r1):
    "The IPv4 RIB, None when zebra gives no answer"
    try:
        return json.loads(r1.vtysh_cmd("show ip route json"))
    except json.JSONDecodeError:
        return None


def rib_protocols(r1, expected):
    "None when every prefix of expected is in the RIB with its protocol"
    routes = rib(r1)
    if routes is None:
        return "zebra gives no answer"
    for prefix, protocol in expected.items():
        found = [entry["protocol"] for entry in routes.get(prefix, [])]
        if found != [protocol]:
            return "{}: protocols {}, expected {}".format(prefix, found, protocol)
    return None


def nhg_subqueue(r1):
    "The counters of the nexthop group subqueue of the meta queue"
    return json.loads(r1.vtysh_cmd("show zebra metaq json"))["subqueues"][0]


@pytest.fixture(scope="module")
def control_routes():
    """
    The router with the LDP (17) and SHARP (24) control routes of a raw
    client in the RIB. Every test that needs them gets them from here, so
    each of the tests can run alone.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    start_client(
        r1,
        ROUTE_LDP,
        [(ROUTE_LDP, "192.0.2.17/32"), (ROUTE_SHARP, "192.0.2.24/32")],
    )

    _, result = topotest.run_and_expect(
        partial(rib_protocols, r1, CONTROLS), None, count=30, wait=1
    )
    assert result is None, "control route not in the RIB: {}".format(result)
    return r1


def test_neighbour_route_types_accepted(control_routes):
    "Routes of LDP (17) and SHARP (24) from a raw client enter the RIB"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = rib_protocols(control_routes, CONTROLS)
    assert result is None, "control route not in the RIB: {}".format(result)


def test_reserved_route_types_rejected(control_routes):
    "Routes with a reserved number never reach the RIB or its queues"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # The baseline is taken with the control routes in the RIB.
    r1 = control_routes
    nhg_before = nhg_subqueue(r1)

    # zebra handles the messages of one client in order: once the marker
    # route is in the RIB, the routes before it have been handled.
    routes = [(num, prefix) for prefix, num in RESERVED_PREFIXES.items()]
    start_client(r1, ROUTE_SHARP, routes + [(ROUTE_SHARP, MARKER)])

    expected = dict(CONTROLS)
    expected[MARKER] = "sharp"
    _, result = topotest.run_and_expect(
        partial(rib_protocols, r1, expected), None, count=30, wait=1
    )
    assert (
        result is None
    ), "zebra did not handle the route sent after the reserved types: {}".format(result)

    routes = rib(r1)
    present = sorted(prefix for prefix in RESERVED_PREFIXES if prefix in routes)
    assert not present, "routes with a reserved type are in the RIB: {}".format(present)

    unknown = sorted(
        prefix
        for prefix, entries in routes.items()
        if any(entry["protocol"] == "unknown" for entry in entries)
    )
    assert not unknown, "routes of an unknown protocol in the RIB: {}".format(unknown)

    nhg_after = nhg_subqueue(r1)
    assert (
        nhg_after == nhg_before
    ), "the nexthop group subqueue was used: {} before, {} after".format(
        nhg_before, nhg_after
    )


def protocol_rows(output):
    "The protocol names of a 'Protocol : route-map' table"
    rows = []
    for line in output.splitlines():
        match = re.match(r"^(\S+)\s+: \S+\s*$", line)
        if match and match.group(1) != "Protocol":
            rows.append(match.group(1))
    return rows


def check_protocol_names(names, what):
    "LDP and SHARP are listed, a reserved number is not"
    assert "ldp" in names and "sharp" in names, "{}: {}".format(what, names)
    assert "unknown" not in names, "{} lists a reserved route type: {}".format(
        what, names
    )


@pytest.mark.parametrize("ipv", ["ip", "ipv6"])
def test_protocol_route_map_display(ipv):
    "show ip protocol and show ipv6 protocol have no row for a reserved type"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    cmd = "show {} protocol".format(ipv)
    check_protocol_names(protocol_rows(r1.vtysh_cmd(cmd)), cmd)


@pytest.mark.parametrize("ipv", ["ip", "ipv6"])
def test_nht_route_map_display(ipv):
    "show ip nht route-map has no row or JSON key for a reserved type"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    cmd = "show {} nht route-map".format(ipv)
    text_names = protocol_rows(r1.vtysh_cmd(cmd))
    check_protocol_names(text_names, cmd)

    output = json.loads(r1.vtysh_cmd(cmd + " json"))
    json_names = list(output["vrfs"]["default"]["protocols"].keys())
    check_protocol_names(json_names, cmd + " json")
    assert set(json_names) == set(text_names), "{}: text {} and JSON {} differ".format(
        cmd, text_names, json_names
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
