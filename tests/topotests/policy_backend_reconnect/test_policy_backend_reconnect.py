#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A daemon that keeps running while mgmtd restarts alone ends the reconnect
with exactly the route-maps, access-lists and prefix-lists that mgmtd
holds, whatever client it has: zebra, ripd and ripngd subscribe to the
policy roots with their own clients, ospfd gets them through the policy
client of the library.

r1 runs mgmtd, zebra, staticd, ripd, ripngd and ospfd from one frr.conf.
mgmtd is stopped, frr.conf changed and mgmtd started again, the other
daemons keep running. Each one's own show output must then follow the
file: an entry deleted from a list, a route-map deleted, and at last no
policy at all. mgmtd restarted with the file they hold, they apply
nothing in between.
"""

import json
import os
import re

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.mgmtd,
    pytest.mark.ripd,
    pytest.mark.ripngd,
    pytest.mark.ospfd,
]

CWD = os.path.dirname(os.path.realpath(__file__))

DIVIDER = "yang-config json"
FILTER = "frr-filter:lib"
ROUTE_MAP = "frr-route-map:lib"

# the daemons that outlive mgmtd's restart and hold the policy
SURVIVORS = ["zebra", "ripd", "ripngd", "ospfd"]

# what each survivor holds after the start, as held() reports it
STARTED = {
    "access-list": {"ACL": [5, 10]},
    "prefix-list": {"PL": [5, 10]},
    "ipv6 prefix-list": {"PL6": [5, 10]},
    "route-map": {"GONE": [10], "RM": [10]},
}
NOTHING = {
    "access-list": {},
    "prefix-list": {},
    "ipv6 prefix-list": {},
    "route-map": {},
}

SHOW = {
    "access-list": ("show ip access-list json", "rules"),
    "prefix-list": ("show ip prefix-list json", "entries"),
    "ipv6 prefix-list": ("show ipv6 prefix-list json", "entries"),
    "route-map": ("show route-map json", "rules"),
}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        extra_daemons=["staticd", "ripd", "ripngd", "ospfd"],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def held(router, daemon):
    """What daemon's own show commands report: for each kind of object
    its names with their sequence numbers. Fails on a daemon that does
    not answer."""
    got = {}
    for kind, (cmd, key) in SHOW.items():
        text = router.vtysh_cmd(cmd, daemon=daemon)
        try:
            out = json.loads(text)
        except ValueError:
            out = None
        assert isinstance(out, dict), "%s did not answer %s: %r" % (daemon, cmd, text)
        objects = out.get(daemon, out)
        got[kind] = {
            name: sorted(entry["sequenceNumber"] for entry in obj[key])
            for name, obj in objects.items()
        }
    return got


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_held(router, expected):
    wrong = {}
    for daemon in SURVIVORS:
        got = held(router, daemon)
        if got != expected:
            wrong[daemon] = got
    assert not wrong, "not %s:\n%s" % (expected, wrong)


def daemon_pids(router):
    return {name: proc.pid for name, proc in router.net.listDaemons()}


def put_config(router, text):
    fname = topotest.get_file(text)
    try:
        router.cmd_raises("cp %s /etc/frr/frr.conf" % fname)
        router.cmd_raises("chown frr:frr /etc/frr/frr.conf")
    finally:
        os.unlink(fname)


def changed(text, change):
    """text, a frr.conf, with change applied to the data of its YANG
    section. A section change leaves empty is left out."""
    head, divider, section = text.partition("\n%s\n" % DIVIDER)
    assert divider, "no YANG section in %s" % text
    doc = json.loads(section)
    change(doc)
    if not doc:
        return head + "\n"
    return "%s\n%s\n%s\n" % (head, DIVIDER, json.dumps(doc, indent=2))


def restart_mgmtd(router, text):
    """Stop mgmtd alone, put text into frr.conf and start mgmtd again with
    it. The other daemons keep running."""
    pids = daemon_pids(router)
    router.net.killRouterDaemons(["mgmtd"])
    put_config(router, text)
    error = router.net.startRouterDaemons(["mgmtd"])
    assert error == "", "starting mgmtd: %s" % error
    config_loads_ok(router)
    now = daemon_pids(router)
    restarted = [d for d in SURVIVORS if now.get(d) != pids.get(d)]
    assert not restarted, "restarted with mgmtd: %s" % restarted


def entries(doc, kind, name):
    for obj in doc[FILTER][kind]:
        if obj["name"] == name:
            return obj["entry"]
    raise AssertionError("no %s %s in %s" % (kind, name, doc))


def drop_entries_and_map(doc):
    "The first entry of each list and the route-map GONE go."
    for kind, name in (
        ("access-list", "ACL"),
        ("prefix-list", "PL"),
        ("prefix-list", "PL6"),
    ):
        entries(doc, kind, name).pop(0)
    maps = doc[ROUTE_MAP]["route-map"]
    doc[ROUTE_MAP]["route-map"] = [m for m in maps if m["name"] != "GONE"]


def drop_policy(doc):
    doc.pop(FILTER)
    doc.pop(ROUTE_MAP)


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_held(r1, STARTED)


def test_entries_deleted_while_mgmtd_down(tgen):
    """Entries and a route-map deleted from the file while mgmtd is down
    are gone from every daemon after the reconnect."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    saved = r1.cmd_raises("cat /etc/frr/frr.conf")
    try:
        restart_mgmtd(r1, changed(saved, drop_entries_and_map))
        wait_held(
            r1,
            {
                "access-list": {"ACL": [10]},
                "prefix-list": {"PL": [10]},
                "ipv6 prefix-list": {"PL6": [10]},
                "route-map": {"RM": [10]},
            },
        )
    finally:
        put_config(r1, saved)


def test_all_policy_deleted_while_mgmtd_down(tgen):
    """A file without any route-map or list: every daemon drops all it
    held after the reconnect."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    saved = r1.cmd_raises("cat /etc/frr/frr.conf")
    try:
        restart_mgmtd(r1, changed(saved, drop_policy))
        wait_held(r1, NOTHING)
    finally:
        put_config(r1, saved)


def test_policy_back_after_restart(tgen):
    """mgmtd restarted with the file of the start: every daemon holds the
    policy of the start again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1, r1.cmd_raises("cat /etc/frr/frr.conf"))
    wait_held(r1, STARTED)


def policy_callbacks(router, daemon, offset):
    """The northbound callbacks daemon logged after offset of its log for
    a node under a route-map or list root, as (event, op, xpath)."""
    with open(os.path.join(router.gearlogdir, daemon + ".log"), "rb") as log:
        log.seek(offset)
        text = log.read().decode("utf-8", "replace")
    return re.findall(
        r"northbound callback: event \[(\w+)\] op \[(\w+)\] "
        r"xpath \[(/(?:%s|%s)[^\]]*)\]" % (FILTER, ROUTE_MAP),
        text,
    )


def test_policy_kept_across_restart_of_mgmtd(tgen):
    """mgmtd restarts alone with the file every daemon holds: none of them
    drops a route-map or a list and creates it again, not even for a
    moment. Each daemon logs every callback it runs, a flap of any length
    shows as an apply callback. A daemon that is back before the load's
    first commit validates each commit of the load as the whole
    configuration it would give it, the text part without the section's
    policy objects among them: those validation callbacks are by design,
    nothing of them is applied."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_held(r1, STARTED)
    debug = "debug northbound callbacks configuration"
    offsets = {}
    for daemon in SURVIVORS:
        r1.vtysh_cmd(debug, daemon=daemon)
        offsets[daemon] = os.path.getsize(os.path.join(r1.gearlogdir, daemon + ".log"))
    try:
        restart_mgmtd(r1, r1.cmd_raises("cat /etc/frr/frr.conf"))
        wait_held(r1, STARTED)
        flapped = {}
        for daemon in SURVIVORS:
            found = [
                cb
                for cb in policy_callbacks(r1, daemon, offsets[daemon])
                if cb[0] == "apply"
            ]
            if found:
                flapped[daemon] = found
        assert not flapped, "apply callbacks across the restart of mgmtd: %s" % flapped
    finally:
        for daemon in SURVIVORS:
            r1.vtysh_cmd("no " + debug, daemon=daemon)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
