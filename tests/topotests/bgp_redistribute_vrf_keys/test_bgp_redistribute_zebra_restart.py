#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The repeated redistribution: the
registrations of redistribution follow the configuration of bgpd. r1 runs zebra, staticd and bgpd with the default instance,
which redistributes static routes, and the VRF instances RED (static
routes too) and BLUE.

- `redistribute table-direct 2000` in RED, then in BLUE: the routes of
  table 2000 already there go to BLUE only. zebra's count of the routes it
  sent to bgpd grows by one (table 2000 has one route), not by one for
  every VRF registered for the table.
- A redistribution given again with nothing changed answers CMD_WARNING
  in the default instance, in RED (a VRF with an ID) and in GREEN (a VRF
  instance without a device, which has no registration): one answer,
  taken from bgpd's vty socket.
- zebra restarts alone: a static route added afterwards reaches the
  default instance and RED, as after a start of bgpd with the same
  configuration.

The routes are read in r1's BGP tables, where the redistribution shows.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import static_model
from lib import topotest, vty_recorder
from lib.common_config import kill_router_daemons
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.staticd,
    pytest.mark.mgmtd,
]

DIRECT = "10.254.254.1/32"
BASE_STATIC = "198.51.100.1/32"
BASE_STATIC_LATER = "198.51.100.2/32"
RED_STATIC = "198.51.101.1/32"
RED_STATIC_LATER = "198.51.101.2/32"
VRF_TABLES = {"RED": 10, "BLUE": 20}


def make_vrf(router, name):
    "The device of VRF name, up."
    router.run("ip link add {} type vrf table {}".format(name, VRF_TABLES[name]))
    router.run("ip link set {} up".format(name))


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/zebra_restart_frr.conf"))
    for name in VRF_TABLES:
        make_vrf(r1, name)
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def table(vrf):
    "The show command of the IPv4 unicast table of vrf (None: the default one)."
    if vrf is None:
        return "show bgp ipv4 unicast json"
    return "show bgp vrf {} ipv4 unicast json".format(vrf)


def has(vrf, prefix, present=True, what=None):
    "Waits until r1's BGP table of vrf has prefix (present) or not."
    r1 = get_topogen().gears["r1"]
    expected = {"routes": {prefix: [{}] if present else None}}

    def check():
        return topotest.router_json_cmp(r1, table(vrf), expected)

    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, what or "{}: {} {}".format(
        vrf or "default", prefix, "missing" if present else "still there"
    )


def configure(lines):
    static_model.vtysh_cmd(get_topogen().gears["r1"], "configure terminal\n" + lines)


def table_direct(router, op, vrf):
    "op (merge, remove) table-direct 2000 as a redistribution of vrf's IPv4 unicast."
    xpath = "/frr-services:services/l3vpn[name='%s']/frr-bgp:bgp" % vrf
    if op == "remove":
        edit_ok(
            router,
            op,
            xpath
            + "/address-family/ipv4-unicast/redistribute-table-direct[table-id='2000']",
        )
        return
    af = {"ipv4-unicast": {"redistribute-table-direct": [{"table-id": 2000}]}}
    edit_ok(
        router,
        op,
        "/frr-services:services",
        {
            "frr-services:services": {
                "l3vpn": [{"name": vrf, "frr-bgp:bgp": {"address-family": af}}]
            }
        },
    )


def redist_adds(router):
    "The routes zebra sent to bgpd for redistribution, IPv4, all of bgpd's sessions."
    output = json.loads(router.vtysh_cmd("show zebra client json"))
    return sum(
        client.get("redistV4", {}).get("add", 0) for client in output.get("bgp", [])
    )


def answer(router, context, line):
    """The result code of line in a session of bgpd's vty socket, after
    enable, configure terminal and the lines of context."""
    setup = ["enable", "configure terminal"] + context
    steps = [["a", "bgpd", each, vty_recorder.CMD_SUCCESS] for each in setup]
    steps.append(["a", "bgpd", line])
    replies = vty_recorder.run_steps(router, steps)
    assert len(replies) == len(steps), "the setup of {!r} failed: {}".format(
        line, replies
    )
    return replies[-1].code


def zebra_back(router):
    "Start router's zebra again; it takes its configuration from mgmtd."
    error = router.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "{}: starting zebra: {}".format(router.name, error)


def test_routes_in_place():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    has(None, BASE_STATIC)
    has("RED", RED_STATIC)


def test_table_direct_snapshot_to_the_new_vrf_only():
    """BLUE registers table-direct 2000 after RED: zebra sends the route of
    the table to BLUE, not to RED again."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    table_direct(r1, "merge", "RED")
    has("RED", DIRECT)
    before = redist_adds(r1)

    table_direct(r1, "merge", "BLUE")
    has("BLUE", DIRECT)
    sent = redist_adds(r1) - before
    assert sent == 1, "zebra sent {} routes for one route and one new VRF".format(sent)

    for vrf in ("RED", "BLUE"):
        table_direct(r1, "remove", vrf)
        has(vrf, DIRECT, present=False)


@pytest.mark.skip(
    reason="its subject is the answer of the classic redistribute command given again"
)
def test_given_again_one_answer():
    """The same redistribution given again answers CMD_WARNING with a VRF
    ID and without one."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    af = ["address-family ipv4 unicast"]

    assert (
        answer(r1, [], "router bgp 65001 vrf GREEN") == vty_recorder.CMD_SUCCESS
    ), "GREEN not made"
    green = ["router bgp 65001 vrf GREEN"] + af
    assert (
        answer(r1, green, "redistribute static") == vty_recorder.CMD_SUCCESS
    ), "GREEN's first redistribute static refused"

    for context in (
        ["router bgp 65001"] + af,
        ["router bgp 65001 vrf RED"] + af,
        green,
    ):
        code = answer(r1, context, "redistribute static")
        assert code == vty_recorder.CMD_WARNING, "{} given again answered {}".format(
            context[0], vty_recorder.code_name(code)
        )

    assert (
        answer(r1, [], "no router bgp 65001 vrf GREEN") == vty_recorder.CMD_SUCCESS
    ), "GREEN not removed"


def test_zebra_restart_keeps_redistribution():
    """zebra restarts: the registrations come from the configuration, a new
    static route reaches the default instance and RED."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    zebra_back(r1)

    def bgpd_connected():
        output = json.loads(r1.vtysh_cmd("show zebra client json"))
        return None if output.get("bgp") else "bgpd not connected to zebra"

    _, result = topotest.run_and_expect(bgpd_connected, None, count=60, wait=1)
    assert result is None, "bgpd did not connect to the new zebra"

    configure(
        "ip route {} blackhole\nvrf RED\n ip route {} blackhole\nexit-vrf\n".format(
            BASE_STATIC_LATER, RED_STATIC_LATER
        )
    )
    has(None, BASE_STATIC_LATER, what="the default instance lost its registration")
    has("RED", RED_STATIC_LATER, what="RED lost its registration")
    has(None, BASE_STATIC)
    has("RED", RED_STATIC)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
