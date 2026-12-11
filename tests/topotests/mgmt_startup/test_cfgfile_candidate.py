# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
After mgmtd's start from configuration files its candidate holds what its
running holds, so that the first commit after the start changes only what
its edit changes, whichever front end sends it.

r1 starts from a per-daemon zebra.conf, which mgmtd reads itself, r2 from
an integrated frr.conf, which vtysh loads. Both hold an interface and two
static routes. A native merge of the root that only adds the description
of another interface must be accepted and leave the interface and the
routes in place.
"""

import json
import os

import pytest
from lib.common_config import step
from lib.mgmt_edit import native_edit_ok
from lib.topogen import Topogen, TopoRouter
from util import check_kernel

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_config(
        TopoRouter.RD_ZEBRA, os.path.join(CWD, "split_r1", "zebra.conf")
    )
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "unified_r2", "frr.conf"))

    # The routers' daemons only: TopoRouter.start() goes on with classic
    # commands on a router with per-daemon files, and a classic command first
    # takes running into a candidate older than it (lib/command.c). The
    # checks are on what the start alone leaves.
    for router in tgen.routers().values():
        result = router.net.startRouter(tgen)
        assert result == "", "%s: %s" % (router.name, result)
    yield tgen
    tgen.stop_topology()


def contents(router, name):
    "mgmtd's datastore name (candidate, running) of router, whole."
    out = router.vtysh_cmd("show mgmt datastore-contents %s json" % name)
    return json.loads(out)


def interface(tree, name):
    "The configuration of interface name in a datastore tree, None without it."
    for ifp in tree.get("frr-interface:lib", {}).get("interface", []):
        if ifp.get("name") == name:
            return ifp
    return None


def check_started(router):
    ifname = router.name + "-eth0"
    running = contents(router, "running")
    assert interface(running, ifname), "%s: running holds no %s:\n%s" % (
        router.name,
        ifname,
        running,
    )
    for prefix in ("11.0.0.0/24", "12.0.0.0/24"):
        result = check_kernel(router, prefix)
        assert result is None, "%s: %s" % (router.name, result)
    return running


@pytest.mark.parametrize("rname", ["r1", "r2"])
def test_candidate_is_running_after_start(tgen, rname):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears[rname]

    step("%s: the candidate holds what running holds after the start" % rname)
    running = check_started(router)
    candidate = contents(router, "candidate")
    assert candidate == running, "%s: candidate %s, running %s" % (
        rname,
        candidate,
        running,
    )


@pytest.mark.parametrize("rname", ["r1", "r2"])
def test_root_merge_after_start(tgen, rname):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears[rname]
    ifname = rname + "-eth0"

    step("%s: a merge of the root changes only what it holds" % rname)
    before = check_started(router)
    data = {"frr-interface:lib": {"interface": [{"name": "lo", "description": "x"}]}}
    native_edit_ok(router, "merge", "/", data)

    after = contents(router, "running")
    lo = interface(after, "lo")
    assert (
        lo and lo.get("description") == "x"
    ), "%s: the merge did not add the description: %s" % (rname, after)
    assert interface(after, ifname) == interface(
        before, ifname
    ), "%s: the merge changed %s: %s -> %s" % (
        rname,
        ifname,
        interface(before, ifname),
        interface(after, ifname),
    )
    for key in before:
        if key != "frr-interface:lib":
            assert after.get(key) == before[key], "%s: the merge changed %s" % (
                rname,
                key,
            )
    for prefix in ("11.0.0.0/24", "12.0.0.0/24"):
        result = check_kernel(router, prefix)
        assert result is None, "%s: %s" % (rname, result)
