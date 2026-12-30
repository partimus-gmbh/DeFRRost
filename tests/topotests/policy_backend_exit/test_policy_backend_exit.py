#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Every daemon that gets its policies, access lists and prefix lists from
mgmtd frees them when it exits.

r1 runs mgmtd and every daemon that takes the policy objects from it. Its
configuration holds IPv4 and IPv6 access lists, a MAC list, prefix lists
and a policy. The last entry of the access-list EMPTIED is
deleted, which leaves the list without entries in every daemon. Then r1
stops: every daemon exits cleanly through its memory report (debug
memstats-at-exit logs it, the logging subsystem's own allocations at the
least), and none reports an object of the policy engines.
"""

import os
import re

import pytest
from lib.mgmt_edit import config_loads_ok, config_subscribers, native_edit_ok
from lib.policy_statements import ACCESS_LISTS, ROOT, at_access_list
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

# The daemons of r1 besides zebra, mgmtd and staticd: all of them get the
# lists from mgmtd, as zebra does.
DAEMONS = [
    "bgpd",
    "ospfd",
    "ospf6d",
    "isisd",
    "pimd",
    "pim6d",
    "pbrd",
    "pathd",
]
# bgpd runs as a model bgpd.
DAEMON_ARGS = {"bgpd": "--model"}

# The daemons that take the lists from mgmtd.
LIST_HOLDERS = ["zebra"] + DAEMONS

# Those that take the policies: the others ask none.
POLICY_HOLDERS = [d for d in LIST_HOLDERS if d not in ("pbrd", "pathd")]

EMPTIED_ENTRY = at_access_list("ipv4", "EMPTIED", 5)

# The line of a memory report at exit (lib/memory.c, log_memstats()).
MEMSTATS_REPORT = "showing active allocations in memory group"

# The memory types of the access lists and of what /policy becomes.
POLICY_MTYPE = re.compile(
    r"memstats:\s+(Access List|Access Filter|Prefix List|[^:]*[Pp]olicy)[^:]*:"
)


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        extra_daemons=["staticd"] + [(d, DAEMON_ARGS.get(d)) for d in DAEMONS],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=60, retry_sleep=1)
def _wait_subscribed(r1):
    subscribers = config_subscribers(r1)
    for root, holders in ((ACCESS_LISTS, LIST_HOLDERS), (ROOT, POLICY_HOLDERS)):
        missing = [d for d in holders if d not in subscribers.get(root, set())]
        if missing:
            return "not subscribed to %s: %s (%s)" % (root, missing, subscribers)
    return None


def test_lists_held(tgen):
    """Every daemon is a backend of mgmtd for the lists. A commit that
    deletes the last entry of EMPTIED returns once all of them applied it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    result = _wait_subscribed(r1)
    assert result is None, result
    native_edit_ok(r1, "delete", EMPTIED_ENTRY)


def test_exit_frees_policy(tgen):
    """r1 stops: every daemon reaches its memory report, none reports a
    list, a list entry or a policy at its exit."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("debug memstats-at-exit")
    errors = r1.stop() or ""
    failed = [
        line
        for line in errors.splitlines()
        if "CORE FOUND" in line or "AddressSanitizer" in line
    ]
    assert not failed, "r1 did not stop cleanly: %s" % errors
    unreported = [
        name
        for name in LIST_HOLDERS
        if MEMSTATS_REPORT not in r1.net.getLog("log", name)
    ]
    assert not unreported, "no memory report at the exit of %s" % unreported
    leaks = {}
    for name in LIST_HOLDERS:
        err = r1.net.getStdErr(name)
        lines = [line for line in err.splitlines() if POLICY_MTYPE.search(line)]
        if lines:
            leaks[name] = lines
    assert not leaks, "policy objects left at exit: %s" % leaks
