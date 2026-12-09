#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The base BGP instance through the model.

r1 runs bgpd in model mode (bgpd --model): the instance is made and ended
by a commit of the BGP of l3vpn default
(/frr-services:services/l3vpn[name='default']/frr-bgp:bgp, the settings of
all instances at /frr-bgp:bgp), the classic `router bgp` is no command there
and bgpd writes no BGP text. r2 runs bgpd as before: the classic command
makes the instance and the running configuration shows it.
"""

import json

import pytest
from lib import vty_recorder
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    edit_ok,
    edit_refused,
    edits_ok,
    vtysh_lines,
)
from lib.topogen import Topogen
from lib.vty_recorder import CMD_ERR_NO_MATCH, CMD_SUCCESS
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: r2, the classic control (tests from line 798 on)"
    ),
]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


# bgpd's answer to "show ip bgp json" without a base instance
# (bgp_vty_find_and_parse_afi_safi_bgp(), bgpd/bgp_vty.c)
NO_INSTANCE = {"warning": "Default BGP instance not found"}


def local_as(router):
    """The AS of the base instance of router, None when bgpd says it has
    none. Any other answer, one that is no JSON included, fails."""
    out = router.vtysh_cmd("show ip bgp json")
    reply = json.loads(out)
    if "localAS" in reply:
        return reply["localAS"]
    assert reply == NO_INSTANCE, "bgpd answered: %s" % out
    return None


def timestamp_precision(router):
    "The timestamp precision bgpd logs with (lib/log_vty.c, show logging)."
    out = router.vtysh_cmd("show logging", daemon="bgpd")
    found = [
        line.split(":", 1)[1].strip()
        for line in out.splitlines()
        if line.startswith("Timestamp precision:")
    ]
    assert len(found) == 1, out
    return int(found[0])


@retry(retry_timeout=30)
def wait_local_as(router, want):
    got = local_as(router)
    return None if got == want else "AS %s where %s was due" % (got, want)


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def test_bgpd_is_a_backend_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None
    # a classic bgpd is a backend too: it takes its route-maps and lists from mgmtd
    assert wait_backend(tgen.gears["r2"]) is None


def test_the_configuration_loads(tgen):
    """vtysh -f /etc/frr/frr.conf exits 0 on the model-mode router, and
    the log setting of r1's frr.conf is in effect in its bgpd: a bgpd in
    model mode keeps the host and logging commands of the classic CLI."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    assert timestamp_precision(r1) == 6


def test_the_classic_command_is_none_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    _, out = vtysh_lines(r1, ["configure terminal", "router bgp 65001"])
    assert "Unknown command" in out, out
    assert local_as(r1) is None


def test_the_model_makes_the_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert wait_local_as(r1, 65001) is None
    assert "router bgp" not in r1.vtysh_cmd("show running-config")


def test_another_as_is_refused_while_the_instance_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: {"autonomous-system": 65002}},
        "l3vpn default: its BGP runs with AS 65001: remove it before giving it AS 65002",
        BGP,
        unchanged=lambda: wait_local_as(r1, 65001) is None,
    )
    assert local_as(r1) == 65001


def test_the_model_ends_the_instance_and_makes_another(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", BGP + "/autonomous-system")
    assert wait_local_as(r1, None) is None
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65002}})
    assert wait_local_as(r1, 65002) is None


# The on/off settings of the instance: the leaf below BGP, the value
# that differs from its default, and the classic line that bgpd shows for it
# in "show bgp state-text" (the state bgpd runs with, as classic text).
ONOFF = [
    ("best-path/med/always-compare", True, "bgp always-compare-med"),
    ("best-path/compare-router-id", True, "bgp bestpath compare-routerid"),
    ("best-path/compare-aigp", True, "bgp bestpath aigp"),
    (
        "best-path/include-confederation-in-as-path-length",
        True,
        "bgp bestpath as-path confed",
    ),
    (
        "best-path/use-imported-attributes",
        True,
        "bgp bestpath use-imported-attributes",
    ),
    ("best-path/compare-as-path-length", False, "bgp bestpath as-path ignore"),
    (
        "best-path/multipath/allow-ebgp-and-ibgp",
        True,
        "bgp bestpath peer-type multipath-relax",
    ),
    ("fast-external-failover", False, "no bgp fast-external-failover"),
    ("graceful-restart/send-end-of-rib", False, "bgp graceful-restart disable-eor"),
    (
        "graceful-restart/preserve-forwarding-state",
        True,
        "bgp graceful-restart preserve-fw-state",
    ),
    ("use-underlay-next-hop-weight", True, "use-underlays-nexthop-weight"),
    ("fast-convergence", True, "bgp fast-convergence"),
    ("accept-martian-next-hop", True, "bgp allow-martian-nexthop"),
    # the default of these depends on the profile: the routers run "traditional"
    ("ebgp-requires-policy", False, "no bgp ebgp-requires-policy"),
    ("log-neighbor-state-changes", True, "bgp log-neighbor-changes"),
    ("display/peer-hostname", True, "bgp default show-hostname"),
    ("display/next-hop-hostname", True, "bgp default show-nexthop-hostname"),
    ("network-requires-rib-route", False, "no bgp network import-check"),
    ("suppress-duplicate-updates", False, "no bgp suppress-duplicates"),
    (
        "send-hard-reset-on-administrative-reset",
        False,
        "no bgp hard-administrative-reset",
    ),
    ("graceful-restart/notification", False, "no bgp graceful-restart notification"),
    ("reject-as-sets", False, "no bgp reject-as-sets"),
    ("best-path/med/deterministic", True, "bgp deterministic-med"),
    ("graceful-shutdown", True, "bgp graceful-shutdown"),
    ("best-path/med/compare-confederation-paths", True, "bgp bestpath med confed"),
    ("best-path/med/missing-as-worst", True, "bgp bestpath med missing-as-worst"),
    ("neighbor-defaults/enforce-first-as", False, "no bgp enforce-first-as"),
    ("neighbor-defaults/capability/dynamic", True, "bgp default dynamic-capability"),
    (
        "neighbor-defaults/capability/software-version",
        True,
        "bgp default software-version-capability",
    ),
    # latest-encoding sets a flag only with software-version on: the pair
    # is tested in test_bgp_model_instance_soft_version.py
    (
        "neighbor-defaults/capability/link-local-next-hop",
        True,
        "bgp default link-local-capability",
    ),
    ("router-advertisement-on-interface-neighbors", False, "no bgp ipv6-auto-ra"),
    # these also refresh the sessions of the instance
    (
        "route-reflection/client-to-client",
        False,
        "no bgp client-to-client reflection",
    ),
    (
        "route-reflection/apply-outbound-set-actions",
        True,
        "bgp route-reflector allow-outbound-policy",
    ),
    (
        "ebgp-next-hop-connected-check",
        False,
        "bgp disable-ebgp-connected-route-check",
    ),
]


def nested(path, value):
    "The JSON of a leaf path below the instance."
    out = value
    for part in reversed(path.split("/")):
        out = {part: out}
    return out


def state_lines(router):
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines()]


@pytest.mark.parametrize("path,value,line", ONOFF)
def test_an_on_off_setting_reaches_the_instance(tgen, path, value, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert line not in state_lines(r1), "%s is on before the commit" % line
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, value)})
    assert line in state_lines(r1), state_lines(r1)
    # written with the other value
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, not value)})
    assert line not in state_lines(r1), state_lines(r1)
    # not written: the default
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, value)})
    assert line in state_lines(r1), state_lines(r1)
    edit_ok(r1, "delete", "%s/%s" % (BGP, path))
    assert line not in state_lines(r1), state_lines(r1)


# The number and value settings of the instance: the leaf, a value that is
# not its default, and the classic line bgpd shows for that value.
NUMBERS = [
    (
        "conditional-advertisement-interval",
        77,
        "bgp conditional-advertisement timer 77",
    ),
    ("packets-per-write", 33, "write-quanta 33"),
    ("default-local-preference", 250, "bgp default local-preference 250"),
    ("minimum-holdtime", 9, "bgp minimum-holdtime 9"),
    ("packets-per-read", 7, "read-quanta 7"),
    ("default-originate/evaluation-interval", 21, "bgp default-originate timer 21"),
    ("advertisement-delay", 44, "advertisement-delay 44"),
    (
        "update-group-packet-queue-limit",
        55,
        "bgp default subgroup-pkt-queue-max 55",
    ),
    ("update-group-coalesce-time", 1500, "coalesce-time 1500"),
    ("router-id", "10.9.9.9", "bgp router-id 10.9.9.9"),
    ("route-reflection/cluster-id", "10.8.8.8", "bgp cluster-id 10.8.8.8"),
    ("confederation/identifier", 65100, "bgp confederation identifier 65100"),
    ("graceful-restart/restart-time", 77, "bgp graceful-restart restart-time 77"),
    (
        "graceful-restart/stale-path-time",
        78,
        "bgp graceful-restart stalepath-time 78",
    ),
    (
        "graceful-restart/select-defer-time",
        79,
        "bgp graceful-restart select-defer-time 79",
    ),
    ("graceful-restart/rib-stale-time", 80, "bgp graceful-restart rib-stale-time 80"),
    (
        "graceful-restart/long-lived-stale-time",
        81,
        "bgp long-lived-graceful-restart stale-time 81",
    ),
]


@pytest.mark.parametrize("path,value,line", NUMBERS)
def test_a_number_setting_reaches_the_instance(tgen, path, value, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start = line.rsplit(" ", 1)[0]

    def shown():
        return [text for text in state_lines(r1) if text.startswith(start)]

    assert shown() == [], "%s is shown before the commit" % start
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, value)})
    assert shown() == [line], state_lines(r1)
    # not written: the default, which bgpd does not show
    edit_ok(r1, "delete", "%s/%s" % (BGP, path))
    assert shown() == [], state_lines(r1)


# The settings of the instance that take one of a few named values: the leaf,
# and its values in the order they are committed, each with the classic line
# bgpd shows for it.
CHOICES = [
    ("neighbor-defaults/admin-state", [("disable", "bgp default shutdown")]),
    (
        "default-originate/set-only-route-map",
        [("unconditional", "bgp default-originate set-only-unconditional")],
    ),
    (
        "labeled-unicast-explicit-null",
        [
            ("ipv4", "bgp labeled-unicast ipv4-explicit-null"),
            ("both", "bgp labeled-unicast explicit-null"),
            ("ipv6", "bgp labeled-unicast ipv6-explicit-null"),
        ],
    ),
    (
        "graceful-restart/mode",
        [
            ("restarter", "bgp graceful-restart"),
            ("disable", "bgp graceful-restart-disable"),
            ("restarter", "bgp graceful-restart"),
        ],
    ),
    (
        "best-path/link-bandwidth",
        [
            ("ignore", "bgp bestpath bandwidth ignore"),
            ("skip-missing", "bgp bestpath bandwidth skip-missing"),
            (
                "default-weight-for-missing",
                "bgp bestpath bandwidth default-weight-for-missing",
            ),
        ],
    ),
]


@pytest.mark.parametrize("path,steps", CHOICES)
def test_a_named_value_reaches_the_instance(tgen, path, steps):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    lines = [line for _, line in steps]

    def shown():
        return [text for text in state_lines(r1) if text in lines]

    assert shown() == [], state_lines(r1)
    for value, line in steps:
        edit_ok(r1, "merge", BGP, {MODULE: nested(path, value)})
        assert shown() == [line], state_lines(r1)
    # not written: the default, which bgpd does not show
    edit_ok(r1, "delete", "%s/%s" % (BGP, path))
    assert shown() == [], state_lines(r1)


def test_the_multipath_of_different_neighbor_as(tgen):
    "The AS_SET leaf says nothing without the leaf that allows the multipath."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    relax = "best-path/multipath/allow-different-neighbor-as"
    as_set = "best-path/multipath/generate-as-set"
    plain = "bgp bestpath as-path multipath-relax"

    def shown():
        return [text for text in state_lines(r1) if text.startswith(plain)]

    assert shown() == []
    edit_ok(r1, "merge", BGP, {MODULE: nested(as_set, True)})
    assert shown() == []
    edit_ok(r1, "merge", BGP, {MODULE: nested(relax, True)})
    assert shown() == [plain + " as-set"]
    edit_ok(r1, "delete", "%s/%s" % (BGP, as_set))
    assert shown() == [plain]
    edit_ok(r1, "merge", BGP, {MODULE: nested(as_set, True)})
    assert shown() == [plain + " as-set"]
    edit_ok(r1, "delete", "%s/%s" % (BGP, relax))
    assert shown() == []
    edit_ok(r1, "delete", "%s/%s" % (BGP, as_set))
    assert shown() == []


def test_a_value_changes_to_another_value(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def shown(start):
        return [text for text in state_lines(r1) if text.startswith(start)]

    for path, start, values in (
        ("router-id", "bgp router-id", ("10.9.9.1", "10.9.9.2")),
        ("route-reflection/cluster-id", "bgp cluster-id", ("10.8.8.1", "0.0.0.0")),
        ("confederation/identifier", "bgp confederation identifier", (65100, 65200)),
        ("update-group-coalesce-time", "coalesce-time", (1500, 1000)),
    ):
        for value in values:
            edit_ok(r1, "merge", BGP, {MODULE: nested(path, value)})
            assert shown(start) == ["%s %s" % (start, value)], state_lines(r1)
        edit_ok(r1, "delete", "%s/%s" % (BGP, path))
        assert shown(start) == [], state_lines(r1)


def test_the_members_of_the_confederation(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    members = BGP + "/confederation/member-as"
    start = "bgp confederation peers"

    def shown():
        return [text for text in state_lines(r1) if text.startswith(start)]

    assert shown() == []
    edit_ok(
        r1, "merge", BGP, {MODULE: nested("confederation/member-as", [65101, 65102])}
    )
    assert shown() == [start + " 65101 65102"]
    edit_ok(r1, "delete", members + "[.='65101']")
    assert shown() == [start + " 65102"]
    edit_ok(r1, "merge", BGP, {MODULE: nested("confederation/member-as", [65103])})
    assert shown() == [start + " 65102 65103"]
    edit_ok(r1, "delete", BGP + "/confederation")
    assert shown() == []


# Settings of the instance that several leaves make together: the JSON below
# the instance, and the classic line bgpd shows for it.
TOGETHER = [
    (
        {"neighbor-defaults": {"timers": {"keepalive": 10, "holdtime": 30}}},
        "timers bgp 10 30",
    ),
    # bgpd holds a keepalive of at most a third of the holdtime
    (
        {"neighbor-defaults": {"timers": {"keepalive": 60, "holdtime": 90}}},
        "timers bgp 30 90",
    ),
    ({"update-delay": {"maximum-delay": 50}}, "update-delay 50"),
    (
        {"update-delay": {"maximum-delay": 50, "establish-wait": 20}},
        "update-delay 50 20",
    ),
    ({"max-med": {"administrative": True}}, "bgp max-med administrative"),
    (
        {"max-med": {"administrative": True, "administrative-med": 4000}},
        "bgp max-med administrative 4000",
    ),
    ({"max-med": {"on-startup-period": 600}}, "bgp max-med on-startup 600"),
    (
        {"max-med": {"on-startup-period": 600, "on-startup-med": 5000}},
        "bgp max-med on-startup 600 5000",
    ),
    (
        {"tcp-keepalive": {"idle": 30, "interval": 5, "probes": 3}},
        "bgp tcp-keepalive 30 5 3",
    ),
    ({"advertise-after-fib-install": True}, "bgp suppress-fib-pending"),
    (
        {
            "advertise-after-fib-install": True,
            "advertise-after-fib-install-delay": 2000,
        },
        "bgp suppress-fib-pending 2000",
    ),
    ({"admin-state": "disable"}, "bgp shutdown"),
    (
        {"admin-state": "disable", "shutdown-sends-notification": False},
        "bgp shutdown no-notify",
    ),
    ({"admin-state": "disable", "shutdown-message": "maintenance"}, "bgp shutdown"),
]


@pytest.mark.parametrize("data,line", TOGETHER)
def test_leaves_that_make_one_setting_reach_the_instance(tgen, data, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert line not in state_lines(r1), "%s is shown before the commit" % line
    edit_ok(r1, "merge", BGP, {MODULE: data})
    assert line in state_lines(r1), state_lines(r1)
    # not written: the default, which bgpd does not show
    for top in data:
        edit_ok(r1, "delete", "%s/%s" % (BGP, top))
    assert line not in state_lines(r1), state_lines(r1)


def test_an_instance_that_is_shut_down_changes_its_notification(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def shown():
        return [text for text in state_lines(r1) if text.startswith("bgp shutdown")]

    edit_ok(r1, "merge", BGP, {MODULE: {"admin-state": "disable"}})
    assert shown() == ["bgp shutdown"]
    edit_ok(r1, "merge", BGP, {MODULE: {"shutdown-sends-notification": False}})
    assert shown() == ["bgp shutdown no-notify"]
    edit_ok(r1, "delete", BGP + "/shutdown-sends-notification")
    assert shown() == ["bgp shutdown"]
    edit_ok(r1, "merge", BGP, {MODULE: {"admin-state": "enable"}})
    assert shown() == []
    edit_ok(r1, "delete", BGP + "/admin-state")
    assert shown() == []


# The address families a neighbor is in by default: the family, the value that
# is not its default, and the classic line bgpd shows for it.
DEFAULT_FAMILIES = [
    ("ipv4-unicast", "disable", "no bgp default ipv4-unicast"),
    ("ipv4-multicast", "enable", "bgp default ipv4-multicast"),
    ("ipv4-vpn", "enable", "bgp default ipv4-vpn"),
    ("ipv4-flowspec", "enable", "bgp default ipv4-flowspec"),
    ("ipv6-unicast", "enable", "bgp default ipv6-unicast"),
    ("ipv6-multicast", "enable", "bgp default ipv6-multicast"),
    ("ipv6-labeled-unicast", "enable", "bgp default ipv6-labeled-unicast"),
    ("ipv6-vpn", "enable", "bgp default ipv6-vpn"),
    ("ipv6-flowspec", "enable", "bgp default ipv6-flowspec"),
    ("l2vpn-evpn", "enable", "bgp default l2vpn-evpn"),
]


def family(name, value):
    return {"neighbor-defaults": {"address-family": {name: {"admin-state": value}}}}


@pytest.mark.parametrize("name,value,line", DEFAULT_FAMILIES)
def test_a_default_family_of_neighbors_reaches_the_instance(tgen, name, value, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert line not in state_lines(r1), "%s is shown before the commit" % line
    edit_ok(r1, "merge", BGP, {MODULE: family(name, value)})
    assert line in state_lines(r1), state_lines(r1)
    edit_ok(r1, "delete", "%s/neighbor-defaults/address-family/%s" % (BGP, name))
    assert line not in state_lines(r1), state_lines(r1)


def test_unicast_and_labeled_unicast_are_not_both_a_default(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    labeled = "bgp default ipv4-labeled-unicast"
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: family("ipv4-labeled-unicast", "enable")},
        "not in both",
        BGP,
        unchanged=lambda: labeled not in state_lines(r1),
    )
    # one commit moves the default from unicast to labeled unicast, and back
    both = family("ipv4-labeled-unicast", "enable")
    both["neighbor-defaults"]["address-family"]["ipv4-unicast"] = {
        "admin-state": "disable"
    }
    edit_ok(r1, "merge", BGP, {MODULE: both})
    assert labeled in state_lines(r1), state_lines(r1)
    assert "no bgp default ipv4-unicast" in state_lines(r1), state_lines(r1)
    edit_ok(r1, "delete", BGP + "/neighbor-defaults/address-family")
    assert labeled not in state_lines(r1), state_lines(r1)
    assert "no bgp default ipv4-unicast" not in state_lines(r1), state_lines(r1)


# The settings of the daemon that no instance has a value of: the leaf below
# all-instances, a value that is not its default, and the classic line.
PROCESS = [
    ("install-routes-in-rib", False, "bgp no-rib"),
    ("send-extra-data-to-zebra", True, "bgp send-extra-data zebra"),
    ("session-dscp", 40, "bgp session-dscp 40"),
    ("input-queue-limit", 5000, "bgp input-queue-limit 5000"),
    ("output-queue-limit", 6000, "bgp output-queue-limit 6000"),
]


@pytest.mark.parametrize("path,value,line", PROCESS)
def test_a_setting_of_the_daemon_reaches_bgpd(tgen, path, value, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert line not in state_lines(r1), "%s is shown before the commit" % line
    edit_ok(r1, "merge", TOP, {MODULE: {"all-instances": nested(path, value)}})
    assert line in state_lines(r1), state_lines(r1)
    edit_ok(r1, "delete", "%s/all-instances/%s" % (TOP, path))
    assert line not in state_lines(r1), state_lines(r1)


# Settings that exist for all instances and for one: the leaf, the value for
# all instances with its classic line, and the instance's own with its line.
SHARED = [
    (
        "graceful-restart/restart-time",
        (99, "bgp graceful-restart restart-time 99"),
        (77, "bgp graceful-restart restart-time 77"),
    ),
    (
        "graceful-restart/stale-path-time",
        (98, "bgp graceful-restart stalepath-time 98"),
        (78, "bgp graceful-restart stalepath-time 78"),
    ),
    (
        "graceful-restart/select-defer-time",
        (97, "bgp graceful-restart select-defer-time 97"),
        (79, "bgp graceful-restart select-defer-time 79"),
    ),
    (
        "graceful-restart/rib-stale-time",
        (96, "bgp graceful-restart rib-stale-time 96"),
        (80, "bgp graceful-restart rib-stale-time 80"),
    ),
    (
        "graceful-restart/mode",
        ("restarter", "bgp graceful-restart"),
        ("disable", "bgp graceful-restart-disable"),
    ),
    (
        "graceful-restart/preserve-forwarding-state",
        (True, "bgp graceful-restart preserve-fw-state"),
        (False, None),
    ),
    ("graceful-shutdown", (True, "bgp graceful-shutdown"), (False, None)),
    (
        "router-advertisement-on-interface-neighbors",
        (False, "no bgp ipv6-auto-ra"),
        (True, None),
    ),
    (
        "advertisement-delay",
        (95, "advertisement-delay 95"),
        (44, "advertisement-delay 44"),
    ),
    (
        "advertise-after-fib-install",
        (True, "bgp suppress-fib-pending"),
        (False, None),
    ),
    (
        "update-delay/maximum-delay",
        (94, "update-delay 94"),
        (50, "update-delay 50"),
    ),
]


@pytest.mark.parametrize("path,everyone,own", SHARED)
def test_the_instance_wins_over_the_setting_of_all_instances(tgen, path, everyone, own):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    lines = [line for _, line in (everyone, own) if line]

    def shown():
        return [text for text in state_lines(r1) if text in lines]

    assert shown() == [], state_lines(r1)
    # for all instances: the instance, which writes nothing, has it
    edit_ok(r1, "merge", TOP, {MODULE: {"all-instances": nested(path, everyone[0])}})
    assert shown() == [everyone[1]], state_lines(r1)
    # the instance's own value wins
    edit_ok(r1, "merge", BGP, {MODULE: nested(path, own[0])})
    assert shown() == [line for line in (own[1],) if line], state_lines(r1)
    # the instance writes none any more: the one of all instances again
    edit_ok(r1, "delete", "%s/%s" % (BGP, path))
    assert shown() == [everyone[1]], state_lines(r1)
    edit_ok(r1, "delete", "%s/all-instances/%s" % (TOP, path))
    assert shown() == [], state_lines(r1)


def router_shown(router, keys):
    "The values of keys in bgpd's show bgp router json, absent ones as None."
    out = router.vtysh_cmd("show bgp router json")
    reply = json.loads(out)
    assert "bgpStartedAt" in reply, "bgpd answered: %s" % out
    return {key: reply.get(key) for key in keys}


@retry(retry_timeout=30)
def wait_router_shown(router, want):
    got = router_shown(router, want.keys())
    return None if got == want else "show bgp router: %s where %s was due" % (got, want)


# Settings of all instances that show bgp router reports for the daemon: the
# data below all-instances, what the show reports with it and without it.
ROUTER_SHOWN = [
    (
        {"graceful-shutdown": True},
        {"bgpGshutEnabled": True},
        {"bgpGshutEnabled": False},
    ),
    (
        {"advertise-after-fib-install": True},
        {"bgpWaitForFibSet": True},
        {"bgpWaitForFibSet": False},
    ),
    (
        {"update-delay": {"maximum-delay": 94}},
        {"bgpUpdateDelayTime": 94, "bgpEstablishWaitTime": 94},
        {"bgpUpdateDelayTime": 0, "bgpEstablishWaitTime": 0},
    ),
    (
        {"update-delay": {"maximum-delay": 94, "establish-wait": 30}},
        {"bgpUpdateDelayTime": 94, "bgpEstablishWaitTime": 30},
        {"bgpUpdateDelayTime": 0, "bgpEstablishWaitTime": 0},
    ),
    (
        {"advertisement-delay": 95},
        {"bgpAdvertisementDelayTime": 95},
        {"bgpAdvertisementDelayTime": None},
    ),
]


@pytest.mark.parametrize("data,everyone,none", ROUTER_SHOWN)
def test_show_bgp_router_reports_the_settings_of_all_instances(
    tgen, data, everyone, none
):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_router_shown(r1, none) is None
    # the instance's own value is not the one of the daemon
    edit_ok(r1, "merge", BGP, {MODULE: data})
    assert wait_router_shown(r1, none) is None
    edit_ok(r1, "merge", TOP, {MODULE: {"all-instances": data}})
    assert wait_router_shown(r1, everyone) is None
    for leaf in data:
        edit_ok(r1, "delete", "%s/%s" % (BGP, leaf))
        edit_ok(r1, "delete", "%s/all-instances/%s" % (TOP, leaf))
    assert wait_router_shown(r1, none) is None


def test_the_notation_of_as_numbers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def shown():
        return [text for text in state_lines(r1) if text.startswith("router bgp")]

    assert shown() == ["router bgp 65002"]
    # the value of the model, the AS as bgpd writes it, and the classic keyword
    for value, number, keyword in (
        ("dot", "65002", "dot"),
        ("dot-plus", "0.65002", "dot+"),
    ):
        edit_ok(r1, "merge", BGP, {MODULE: {"as-notation": value}})
        assert shown() == ["router bgp %s as-notation %s" % (number, keyword)]
    edit_ok(r1, "delete", BGP + "/as-notation")
    assert shown() == ["router bgp 65002"]


@retry(retry_timeout=30)
def wait_lines(router, lines):
    got = state_lines(router)
    missing = [line for line in lines if line not in got]
    return "not shown: %s in %s" % (missing, got) if missing else None


def test_saved_settings_are_there_after_a_restart(tgen):
    "write memory keeps the BGP settings, a restart of the router applies them."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    data = {
        "router-id": "10.9.9.9",
        "best-path": {"compare-router-id": True},
        "graceful-restart": {"restart-time": 77, "mode": "restarter"},
        "confederation": {"identifier": 65100, "member-as": [65101, 65102]},
        "neighbor-defaults": {"timers": {"keepalive": 10, "holdtime": 30}},
    }
    everyone = {"all-instances": {"session-dscp": 40, "graceful-shutdown": True}}
    lines = [
        "router bgp 65002",
        "bgp router-id 10.9.9.9",
        "bgp bestpath compare-routerid",
        "bgp graceful-restart restart-time 77",
        "bgp graceful-restart",
        "bgp confederation identifier 65100",
        "bgp confederation peers 65101 65102",
        "timers bgp 10 30",
        "bgp session-dscp 40",
        "bgp graceful-shutdown",
    ]
    edits_ok(r1, [("merge", BGP, {MODULE: data}), ("merge", TOP, {MODULE: everyone})])
    assert wait_lines(r1, lines) is None
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.stop()
    r1.start()
    config_loads_ok(r1)
    assert wait_backend(r1) is None
    assert wait_local_as(r1, 65002) is None
    assert wait_lines(r1, lines) is None
    assert "router bgp" not in r1.vtysh_cmd("show running-config")
    assert timestamp_precision(r1) == 6


def test_a_log_command_leaves_the_instance_of_the_model(tgen):
    """A log command reaches the model-mode bgpd through its own CLI, which
    commits from a candidate of its own: the commit takes nothing of what
    mgmtd sent away (lib/mgmt_be_client.c), the instance keeps its AS and
    its settings, and the next commit of the model still applies."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    lines = ["router bgp 65002", "bgp router-id 10.9.9.9", "bgp session-dscp 40"]
    assert wait_lines(r1, lines) is None
    config(r1, "configure terminal\nlog timestamp precision 3\n")
    assert timestamp_precision(r1) == 3
    assert local_as(r1) == 65002
    assert wait_lines(r1, lines) is None
    edit_ok(r1, "merge", BGP, {MODULE: {"router-id": "10.9.9.8"}})
    assert wait_lines(r1, ["router bgp 65002", "bgp router-id 10.9.9.8"]) is None
    config(r1, "configure terminal\nlog timestamp precision 6\n")
    assert timestamp_precision(r1) == 6
    edit_ok(r1, "merge", BGP, {MODULE: {"router-id": "10.9.9.9"}})
    assert wait_lines(r1, lines) is None


def test_the_classic_mode_is_as_before(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    config(r2, "configure terminal\nrouter bgp 65010\n")
    assert wait_local_as(r2, 65010) is None
    assert "router bgp 65010" in r2.vtysh_cmd("show running-config")


def bgpd_replies(router, lines):
    """bgpd's replies to lines, in one session of its vty socket. The
    session starts at view privilege, `enable` raises it (vtysh_accept() in
    lib/vty.c)."""
    return vty_recorder.Recorder(router).run(lines)


def codes(replies):
    return [reply.code for reply in replies]


def stripped(reply):
    return [line.strip() for line in vty_recorder.text(reply.output).splitlines()]


# A classic command that configures BGP from the configuration node, one of
# each file outside bgpd/bgp_vty.c and bgpd/bgp_filter.c (bgp_model_policy
# has the AS path lists), with the command that takes it back. bgpd/bgp_snmp.c
# is not here: its commands exist only with the snmp module, which the
# routers do not load.
CLASSIC_COMMANDS = [
    # bgpd/bgp_evpn_vty.c
    (
        "bgp evpn malformed-route-handling withdraw-update",
        "no bgp evpn malformed-route-handling",
    ),
    # bgpd/bgp_dump.c
    ("dump bgp all /tmp/bgp_model_instance.dump", "no dump bgp all"),
]


@pytest.mark.parametrize("command,undo", CLASSIC_COMMANDS)
def test_a_classic_command_is_none_in_model_mode(tgen, command, undo):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    replies = bgpd_replies(r1, ["enable", "configure terminal", command])
    assert codes(replies) == [CMD_SUCCESS, CMD_SUCCESS, CMD_ERR_NO_MATCH], replies
    replies = bgpd_replies(r2, ["enable", "configure terminal", command, undo])
    assert codes(replies) == [CMD_SUCCESS] * 4, replies


def test_the_state_text_needs_model_mode_and_enable(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    assert wait_local_as(r1, 65002) is None
    # r1 at view privilege: no such command, then with enable the state
    replies = bgpd_replies(r1, ["show bgp state-text", "enable", "show bgp state-text"])
    assert codes(replies) == [CMD_ERR_NO_MATCH, CMD_SUCCESS, CMD_SUCCESS], replies
    assert "router bgp 65002" not in stripped(replies[0])
    assert "router bgp 65002" in stripped(replies[2]), replies[2]
    # a classic bgpd has none at either privilege
    replies = bgpd_replies(r2, ["show bgp state-text", "enable", "show bgp state-text"])
    assert codes(replies) == [CMD_ERR_NO_MATCH, CMD_SUCCESS, CMD_ERR_NO_MATCH], replies


def test_no_password_at_view_privilege_in_classic_mode(tgen):
    "The commands this work added print no password to a session without enable."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    secret = "model-secret-7"
    config(
        r2,
        "configure terminal\nrouter bgp 65010\n"
        " neighbor SECRETS peer-group\n"
        " neighbor SECRETS password %s\n" % secret,
    )
    # the password is configured: the running configuration shows it
    replies = bgpd_replies(r2, ["enable", "show running-config"])
    assert codes(replies) == [CMD_SUCCESS, CMD_SUCCESS], replies
    assert "neighbor SECRETS password %s" % secret in stripped(replies[1]), replies[1]
    for command in ("show bgp state-text",):
        reply = bgpd_replies(r2, [command])[0]
        assert reply.code == CMD_ERR_NO_MATCH, reply
        assert secret not in vty_recorder.text(reply.output), reply
    config(
        r2, "configure terminal\nrouter bgp 65010\n no neighbor SECRETS peer-group\n"
    )
