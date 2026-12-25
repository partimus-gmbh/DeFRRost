#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What bgpd in model mode refuses of the base instance, and settings that
read leaves of the instance and of all instances together.

r1 runs bgpd --model. r2 runs bgpd --model -n: it installs no routes in
the RIB, whatever the model says.
"""

import json
import os

import pytest
from lib.mgmt_edit import datastore, edit_ok, edit_refused, edits_ok, vtysh_lines
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
SERVICES = "/frr-services:services"
MODULE = "frr-bgp:bgp"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model -n")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def local_as(router):
    "The AS of the base instance of router, None when it has none."
    try:
        return json.loads(router.vtysh_cmd("show ip bgp json")).get("localAS")
    except ValueError:
        return None


@retry(retry_timeout=30)
def wait_local_as(router, want):
    got = local_as(router)
    return None if got == want else "AS %s where %s was due" % (got, want)


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def state_lines(router):
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines()]


def shown(router, start):
    return [text for text in state_lines(router) if text.startswith(start)]


def commit_status(router, op, xpath, data):
    "An edit committed in an exclusive session: vtysh's exit status and output."
    line = "edit %s %s %s" % (op, xpath, json.dumps(data, separators=(",", ":")))
    return vtysh_lines(
        router, ["/!md-cli", "edit-config exclusive", line, "commit", "quit-config"]
    )


def test_bgpd_is_a_backend_of_both(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None
    assert wait_backend(tgen.gears["r2"]) is None


# A shutdown message of 128 characters that are 2 bytes each in UTF-8: the
# YANG length (characters) takes it, the message (bytes) does not.
TOO_LONG = "é" * 128
LONGEST = "é" * 127 + "a"


def test_a_shutdown_message_too_long_in_bytes_when_the_instance_is_made(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def no_instance():
        assert local_as(r1) is None

    # l3vpn default is not there yet: the services are compared
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: {"autonomous-system": 65001, "shutdown-message": TOO_LONG}},
        "Shutdown message size exceeded 255",
        SERVICES,
        unchanged=no_instance,
    )


@retry(retry_timeout=30)
def wait_listen_tos(router, want):
    "Every IPv4 socket that listens on port 179 holds the TOS want."
    out = router.cmd("python3 %s 179" % os.path.join(CWD, "listen_tos.py"))
    got = [int(word) for word in out.split()]
    return (
        None
        if got and got == [want] * len(got)
        else "TOS %s where %s was due" % (got, want)
    )


def test_the_listener_of_a_new_instance_has_the_dscp_of_its_commit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edits_ok(
        r1,
        [
            ("merge", BGP, {MODULE: {"autonomous-system": 65001}}),
            ("merge", TOP, {MODULE: {"all-instances": {"session-dscp": 40}}}),
        ],
    )
    assert wait_local_as(r1, 65001) is None
    assert shown(r1, "bgp session-dscp") == ["bgp session-dscp 40"]
    assert wait_listen_tos(r1, 40 << 2) is None
    # a change counts for sockets opened after it: the listener keeps its value
    edit_ok(r1, "merge", TOP, {MODULE: {"all-instances": {"session-dscp": 10}}})
    assert shown(r1, "bgp session-dscp") == ["bgp session-dscp 10"]
    assert wait_listen_tos(r1, 40 << 2) is None
    edit_ok(r1, "delete", TOP + "/all-instances/session-dscp")
    assert shown(r1, "bgp session-dscp") == []


def test_a_shutdown_message_too_long_in_bytes_for_a_running_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def still_running():
        assert local_as(r1) == 65001

    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: {"shutdown-message": TOO_LONG}},
        "Shutdown message size exceeded 255",
        BGP,
        unchanged=still_running,
    )
    edit_ok(r1, "merge", BGP, {MODULE: {"shutdown-message": LONGEST}})
    edit_ok(r1, "delete", BGP + "/shutdown-message")


def test_the_leaves_of_the_update_delay_are_inherited_each_by_itself(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def delay():
        return shown(r1, "update-delay")

    def kept():
        assert delay() == ["update-delay 90 20"], state_lines(r1)

    assert delay() == []
    # the delay for all instances, the wait of the instance
    edit_ok(
        r1,
        "merge",
        TOP,
        {MODULE: {"all-instances": {"update-delay": {"maximum-delay": 90}}}},
    )
    assert delay() == ["update-delay 90"]
    edit_ok(r1, "merge", BGP, {MODULE: {"update-delay": {"establish-wait": 20}}})
    assert delay() == ["update-delay 90 20"]
    # a change for all instances that makes the wait longer than the delay
    edit_refused(
        r1,
        "merge",
        TOP,
        {MODULE: {"all-instances": {"update-delay": {"maximum-delay": 10}}}},
        "update-delay less than the establish-wait",
        TOP,
        unchanged=kept,
    )
    edit_ok(r1, "delete", BGP + "/update-delay")
    edit_ok(r1, "delete", TOP + "/all-instances/update-delay")
    assert delay() == []
    # the other way round: the delay of the instance, the wait for all
    edits_ok(
        r1,
        [
            ("merge", BGP, {MODULE: {"update-delay": {"maximum-delay": 90}}}),
            (
                "merge",
                TOP,
                {MODULE: {"all-instances": {"update-delay": {"establish-wait": 20}}}},
            ),
        ],
    )
    assert delay() == ["update-delay 90 20"]
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: {"update-delay": {"maximum-delay": 10}}},
        "update-delay less than the establish-wait",
        BGP,
        unchanged=kept,
    )
    edit_ok(r1, "delete", BGP + "/update-delay")
    edit_ok(r1, "delete", TOP + "/all-instances/update-delay")
    assert delay() == []


def test_router_id_0_0_0_0_is_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def no_router_id():
        assert shown(r1, "bgp router-id") == [], state_lines(r1)

    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: {"router-id": "0.0.0.0"}},
        "remove router-id to let zebra choose one",
        BGP,
        unchanged=no_router_id,
    )


def test_tcp_keepalive_takes_what_linux_takes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        BGP,
        {MODULE: {"tcp-keepalive": {"idle": 32767, "interval": 32767, "probes": 3}}},
    )
    assert shown(r1, "bgp tcp-keepalive") == ["bgp tcp-keepalive 32767 32767 3"]
    # one more is refused; the text is libyang's and not checked here
    for leaf in ("idle", "interval"):
        before = {name: datastore(r1, name, BGP) for name in ("running", "candidate")}
        commit_status(r1, "merge", BGP, {MODULE: {"tcp-keepalive": {leaf: 32768}}})
        for name, tree in before.items():
            assert datastore(r1, name, BGP) == tree, "%s took %s 32768" % (name, leaf)
        assert shown(r1, "bgp tcp-keepalive") == ["bgp tcp-keepalive 32767 32767 3"]
    edit_ok(r1, "delete", BGP + "/tcp-keepalive")
    assert shown(r1, "bgp tcp-keepalive") == []


def test_a_new_notation_reaches_the_members_of_the_confederation(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start = "bgp confederation peers"
    edit_ok(r1, "merge", BGP, {MODULE: {"confederation": {"member-as": [65101]}}})
    assert shown(r1, start) == [start + " 65101"]
    edit_ok(r1, "merge", BGP, {MODULE: {"as-notation": "dot-plus"}})
    assert shown(r1, start) == [start + " 0.65101"]
    edit_ok(r1, "delete", BGP + "/as-notation")
    assert shown(r1, start) == [start + " 65101"]
    edit_ok(r1, "delete", BGP + "/confederation")
    assert shown(r1, start) == []


# Settings the model has and bgpd does not build yet: the node and the JSON
# below it that writes one. A leaf written with its default value counts,
# but for the two values of a leaf that bgpd builds otherwise.
NOT_BUILT = [
    (BGP, {"srv6": {"locator": "loc1"}}),
    (BGP, {"srv6": {"srv6-only": True}}),
    (BGP, {"srv6": {"encapsulation-behavior": "h-encaps-red"}}),
    (BGP, {"srv6": {"vpn-sid": "auto"}}),
    (BGP, {"best-path": {"prefer-mpls-over-srv6": False}}),
    # all-instances/interface is built but its label swap
    # (bgp_model_vpn/test_bgp_model_interface_flags.py); false is taken
    (
        TOP,
        {
            "all-instances": {
                "interface": [{"name": "r1-eth0", "l3vpn-multi-domain-switching": True}]
            }
        },
    ),
    # the label of each next hop; per-vrf is taken
    (
        BGP,
        {
            "address-family": {
                "ipv4-unicast": {
                    "vpn-leaking": {"export-label-allocation": "per-next-hop"}
                }
            }
        },
    ),
]


@pytest.mark.parametrize("path,data", NOT_BUILT)
def test_a_setting_that_is_not_built_is_refused(tgen, path, data):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(r1, "merge", path, {MODULE: data}, "is not built yet", path)


# Built settings of all instances that are refused: r1's bgpd runs without
# the snmp module, a dump needs a path. The JSON below all-instances, the
# text of the refusal.
REFUSED_BUILT = [
    (
        {"snmp": {"agentx": True}},
        "bgpd was started without the snmp module (-M snmp): "
        "all-instances/snmp/agentx cannot be true",
    ),
    (
        {"mrt-dump": {"updates": {"extended-timestamp": True}}},
        "all-instances/mrt-dump/updates: extended-timestamp without a path: "
        "the dump needs a path",
    ),
]


@pytest.mark.parametrize(
    "data,message", REFUSED_BUILT, ids=["snmp-agentx", "mrt-dump-no-path"]
)
def test_a_built_setting_of_all_instances_is_refused(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(r1, "merge", TOP, {MODULE: {"all-instances": data}}, message, TOP)


def test_no_kernel_stays_after_commits(tgen):
    "bgpd started with -n keeps routes out of the RIB through every commit."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]

    def no_rib():
        assert "bgp no-rib" in state_lines(r2), state_lines(r2)

    edit_ok(
        r2,
        "merge",
        BGP,
        {
            MODULE: {
                "autonomous-system": 65003,
                "best-path": {"compare-router-id": True},
            }
        },
    )
    assert wait_local_as(r2, 65003) is None
    assert "bgp bestpath compare-routerid" in state_lines(r2)
    no_rib()
    edit_ok(r2, "merge", BGP, {MODULE: {"default-local-preference": 250}})
    no_rib()
    # true written explicitly is refused, naming the start option
    edit_refused(
        r2,
        "merge",
        TOP,
        {MODULE: {"all-instances": {"install-routes-in-rib": True}}},
        "bgpd was started with -n/--no_kernel",
        TOP,
        unchanged=no_rib,
    )
    # false agrees with the start option, and removing it does not lift it
    edit_ok(
        r2, "merge", TOP, {MODULE: {"all-instances": {"install-routes-in-rib": False}}}
    )
    no_rib()
    edit_ok(r2, "delete", TOP + "/all-instances/install-routes-in-rib")
    no_rib()
    # the instance goes with its BGP: one that writes a leaf needs its AS
    edit_ok(r2, "delete", BGP)
    assert wait_local_as(r2, None) is None
    no_rib()
