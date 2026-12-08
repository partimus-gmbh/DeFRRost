#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The validation of bgpd --model reads what a commit makes effective.

- The update-delay pair: a maximum-delay written in the instance or for
  all instances, 0 included, bounds the establish-wait, wherever each is
  written. A wait is refused, not dropped, when a change for all
  instances makes the maximum 0.
- The base instance (the BGP of l3vpn default) that writes a setting
  without an AS is refused for the AS, whatever the setting.

r1 runs bgpd --model. bgpd's state is read from `show bgp state-text`.
"""

import json

import pytest
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok, edits_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
SERVICES = "/frr-services:services"
MODULE = "frr-bgp:bgp"
VIEW = TOP + "/view[name='%s']"
# the key of the base instance
BASE = ""
WAIT_REFUSED = "update-delay less than the establish-wait"
# the text of bgpd/bgp_model.h, behind the l3vpn
NO_AS = (
    "l3vpn default: the BGP of l3vpn default needs an AS: "
    "write autonomous-system in it"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def show_json(router, command):
    "The JSON of a show. Output that is no JSON fails the test."
    out = router.vtysh_cmd(command)
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))


def local_as(router):
    "The AS of the base instance of router, None when it has none."
    return show_json(router, "show ip bgp json").get("localAS")


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def blocks(router):
    """The instances of the state text: the view name (BASE for the base
    instance) to the lines of its block, each line stripped."""
    out = router.vtysh_cmd("show bgp state-text")
    found = {}
    current = None
    for line in out.splitlines():
        line = line.rstrip()
        if line.startswith("router bgp "):
            words = line.split()
            key = words[words.index("view") + 1] if "view" in words else BASE
            current = found.setdefault(key, [])
            current.append(line)
        elif line == "exit":
            current = None
        elif current is not None:
            current.append(line.strip())
    return found


def delay_lines(router, name):
    got = blocks(router)
    assert name in got, "no instance %r in the state text: %s" % (name, got)
    return [line for line in got[name] if line.startswith("update-delay")]


def all_maximum(value):
    return {MODULE: {"all-instances": {"update-delay": {"maximum-delay": value}}}}


def test_bgpd_is_a_backend(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None


def test_a_maximum_of_0_for_all_instances_refuses_a_written_wait(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edits_ok(
        r1,
        [
            (
                "merge",
                BGP,
                {
                    MODULE: {
                        "autonomous-system": 65001,
                        "update-delay": {"establish-wait": 20},
                    }
                },
            ),
            (
                "merge",
                TOP,
                {
                    MODULE: {
                        "view": [
                            {
                                "name": "v1",
                                "autonomous-system": 65010,
                                "update-delay": {"establish-wait": 20},
                            }
                        ],
                        "all-instances": {"update-delay": {"maximum-delay": 90}},
                    }
                },
            ),
        ],
    )
    for name in (BASE, "v1"):
        assert delay_lines(r1, name) == ["update-delay 90 20"], blocks(r1)

    def kept():
        for name in (BASE, "v1"):
            assert delay_lines(r1, name) == ["update-delay 90 20"], blocks(r1)

    edit_refused(r1, "merge", TOP, all_maximum(0), WAIT_REFUSED, TOP, unchanged=kept)
    # without the wait of the base instance, the one of the view is refused
    edit_ok(r1, "delete", BGP + "/update-delay")
    assert delay_lines(r1, BASE) == ["update-delay 90"], blocks(r1)

    def view_kept():
        assert delay_lines(r1, BASE) == ["update-delay 90"], blocks(r1)
        assert delay_lines(r1, "v1") == ["update-delay 90 20"], blocks(r1)

    edit_refused(
        r1, "merge", TOP, all_maximum(0), WAIT_REFUSED, TOP, unchanged=view_kept
    )
    # without a written wait a maximum of 0 is no delay
    edit_ok(r1, "delete", VIEW % "v1" + "/update-delay")
    edit_ok(r1, "merge", TOP, all_maximum(0))
    for name in (BASE, "v1"):
        assert delay_lines(r1, name) == [], blocks(r1)
    edit_ok(r1, "delete", TOP + "/all-instances/update-delay")
    edit_ok(r1, "delete", VIEW % "v1")


def test_a_wait_without_a_maximum_anywhere_is_no_delay(tgen):
    "As the YANG has it in one node: the wait waits for a maximum."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: {"update-delay": {"establish-wait": 20}}})
    assert delay_lines(r1, BASE) == [], blocks(r1)
    edit_ok(r1, "merge", TOP, all_maximum(90))
    assert delay_lines(r1, BASE) == ["update-delay 90 20"], blocks(r1)
    edit_ok(r1, "delete", BGP + "/update-delay")
    edit_ok(r1, "delete", TOP + "/all-instances/update-delay")
    assert delay_lines(r1, BASE) == [], blocks(r1)
    edit_ok(r1, "delete", BGP + "/autonomous-system")


def no_base_instance(router):
    "A check for edit_refused(): the base instance has no AS."

    def check():
        assert local_as(router) is None

    return check


# What the base instance writes while it has no AS, the merges of one
# commit each: a setting that is valid, one that its own rule refuses, and
# one that the delay of all instances refuses. The AS is refused first.
TOO_LONG = "é" * 128
WITHOUT_AS = [
    [("merge", BGP, {MODULE: {"router-id": "10.9.9.9"}})],
    [("merge", BGP, {MODULE: {"router-id": "0.0.0.0"}})],
    [("merge", BGP, {MODULE: {"shutdown-message": TOO_LONG}})],
    [
        ("merge", BGP, {MODULE: {"update-delay": {"establish-wait": 20}}}),
        ("merge", TOP, all_maximum(10)),
    ],
]


@pytest.mark.parametrize(
    "edits",
    WITHOUT_AS,
    ids=["router-id", "router-id-zero", "shutdown-message", "update-delay"],
)
def test_the_base_instance_without_an_as_is_refused(tgen, edits):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert local_as(r1) is None
    edits_refused(r1, edits, NO_AS, [SERVICES, TOP], unchanged=no_base_instance(r1))


def test_the_as_is_given_after_the_refusals(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert local_as(r1) == 65001
    edit_ok(r1, "delete", BGP + "/autonomous-system")
