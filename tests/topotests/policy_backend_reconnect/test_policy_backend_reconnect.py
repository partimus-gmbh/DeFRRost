#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A daemon that keeps running while mgmtd restarts alone ends the reconnect
with exactly the policies, access lists and prefix lists that mgmtd holds.

r1 runs mgmtd, zebra, staticd and ospfd from one frr.conf. Its policy RM lets
the static route 10.0.1.0/24 into the kernel and into OSPF.
mgmtd is stopped, frr.conf changed and mgmtd started again, the other
daemons keep running. Each one's own show output must then follow the
file: an entry deleted from a list, a policy deleted, and at last no
policy at all. mgmtd restarted with the file they hold, they apply
nothing in between.
"""

import json
import os
import re

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok
from lib.policy_statements import ACCESS, POLICY, found
from lib.route_watch import RouteWatch
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.mgmtd,
    pytest.mark.ospfd,
]

CWD = os.path.dirname(os.path.realpath(__file__))

DIVIDER = "yang-config json"
ROUTE = "10.0.1.0/24"

# the daemons that outlive mgmtd's restart and hold the policy
SURVIVORS = ["zebra", "ospfd"]

# what each survivor holds after the start, as held() reports it
STARTED = {
    "access-list": {"ACL": [5, 10]},
    "prefix-list": {"PL": [ROUTE, "10.0.2.0/24"]},
    "ipv6 prefix-list": {"PL6": ["2001:db8:1::/64", "2001:db8:2::/64"]},
    "route-map": {"GONE": ["10"], "RM": ["10"]},
}
NOTHING = {
    "access-list": {},
    "prefix-list": {},
    "ipv6 prefix-list": {},
    "route-map": {},
}

# the command, where its objects have their entries, and what names an entry
SHOW = {
    "access-list": ("show ip access-list json", "rules", "sequenceNumber"),
    "prefix-list": ("show ip prefix-list json", "entries", "prefix"),
    "ipv6 prefix-list": ("show ipv6 prefix-list json", "entries", "prefix"),
    "route-map": ("show route-map json", "rules", "name"),
}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        extra_daemons=["staticd", "ospfd"],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def held(router, daemon):
    """What daemon's own show commands report: for each kind of object
    its names with what names their entries. Fails on a daemon that does
    not answer."""
    got = {}
    for kind, (cmd, key, word) in SHOW.items():
        text = router.vtysh_cmd(cmd, daemon=daemon)
        try:
            out = json.loads(text)
        except ValueError:
            out = None
        assert isinstance(out, dict), "%s did not answer %s: %r" % (daemon, cmd, text)
        objects = out.get(daemon, out)
        got[kind] = {
            name: sorted(entry[word] for entry in obj[key])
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


def drop_entries_and_policy(doc):
    "The last entry of each list and the policy GONE go."
    doc[ACCESS]["access-list"][0]["entry"].pop()
    for name in ("PL", "PL6"):
        found(doc[POLICY], "prefix-list", name)["prefix"].pop()
    doc[POLICY]["policy-statement"].remove(
        found(doc[POLICY], "policy-statement", "GONE")
    )


def drop_policy(doc):
    "Every list and policy goes, and what names one."
    doc.pop(ACCESS)
    doc.pop(POLICY)
    doc["frr-vrf:vrf"][0].pop("frr-router:router")


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_held(r1, STARTED)


def test_entries_deleted_while_mgmtd_down(tgen):
    """Entries and a policy deleted from the file while mgmtd is down
    are gone from every daemon after the reconnect."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    saved = r1.cmd_raises("cat /etc/frr/frr.conf")
    try:
        restart_mgmtd(r1, changed(saved, drop_entries_and_policy))
        wait_held(
            r1,
            {
                "access-list": {"ACL": [5]},
                "prefix-list": {"PL": [ROUTE]},
                "ipv6 prefix-list": {"PL6": ["2001:db8:1::/64"]},
                "route-map": {"RM": ["10"]},
            },
        )
    finally:
        put_config(r1, saved)


def test_all_policy_deleted_while_mgmtd_down(tgen):
    """A file without any policy or list: every daemon drops all it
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


def list_callbacks(router, daemon, offset):
    """The northbound callbacks daemon logged after offset of its log for
    a node of the access lists, as (event, op, xpath)."""
    with open(os.path.join(router.gearlogdir, daemon + ".log"), "rb") as log:
        log.seek(offset)
        text = log.read().decode("utf-8", "replace")
    return re.findall(
        r"northbound callback: event \[(\w+)\] op \[(\w+)\] "
        r"xpath \[(/%s[^\]]*)\]" % ACCESS,
        text,
    )


def lsa_age(router):
    "The age of the LSA that ospfd has for ROUTE, None when there is none."
    out = router.vtysh_cmd("show ip ospf database external json", isjson=True)
    assert "routerId" in out, "no database in %s" % out
    ages = [
        lsa["lsaAge"]
        for lsa in out.get("asExternalLinkStates", [])
        if lsa["linkStateId"] == ROUTE.split("/", maxsplit=1)[0]
    ]
    return ages[0] if ages else None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_lsa_age(router, age):
    "The LSA is older than age and is not on its way out (MaxAge)."
    now = lsa_age(router)
    if now is not None and age <= now < 3600:
        return None
    return "the LSA has age %s" % now


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_installed(router):
    out = router.vtysh_cmd("show ip route %s json" % ROUTE, isjson=True)
    held = out.get(ROUTE, [{}])[0].get("installed")
    return None if held else "%s is not in the kernel: %s" % (ROUTE, out)


def test_policy_kept_across_restart_of_mgmtd(tgen):
    """mgmtd restarts alone with the file every daemon holds: none of them
    drops a policy or a list and creates it again, not even for a
    moment. What RM takes would go and come back: the kernel reports no
    change of the route, and the LSA of ospfd grows older than it was. Each
    daemon logs every callback it runs, a flap of an access list of any
    length shows as an apply callback. A daemon that is back before the load's
    first commit validates each commit of the load as the whole
    configuration it would give it, the text part without the section's
    lists among them: those validation callbacks are by design,
    nothing of them is applied."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_held(r1, STARTED)
    assert wait_installed(r1) is None
    assert wait_lsa_age(r1, 2) is None
    age = lsa_age(r1)
    routes = RouteWatch(r1)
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
                for cb in list_callbacks(r1, daemon, offsets[daemon])
                if cb[0] == "apply"
            ]
            if found:
                flapped[daemon] = found
        assert not flapped, "apply callbacks across the restart of mgmtd: %s" % flapped
        assert routes.changes(ROUTE) == []
        assert lsa_age(r1) >= age, "ospfd made the LSA again"
    finally:
        routes.stop()
        for daemon in SURVIVORS:
            r1.vtysh_cmd("no " + debug, daemon=daemon)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
