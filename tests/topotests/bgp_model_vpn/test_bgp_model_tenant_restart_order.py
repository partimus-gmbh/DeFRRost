#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A configuration that runs is taken the same way by a new bgpd, whichever of
zebra and mgmtd reaches it first: no rule that refuses a tree reads what
zebra announces (its VRFs, their ids and names).

r1 runs bgpd --model with the base instance, the tenant RED on the VRF red
(there), the tenant BLUE on the VRF blue (never there, its instance waits
unlinked) and the view green, made before a VRF green appeared.

- zebra first: a lock on mgmtd's running holds up the init of the new
  bgpd (the barrier) until bgpd knows every VRF of zebra, then mgmtd sends
  the tree.
- mgmtd first: zebra is stopped with bgpd, the new bgpd takes the tree,
  then zebra starts and announces the VRFs.

After each, the base instance, both tenants and the view run as before.
"""

import contextlib
import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry
from tenant_lib import (
    BGP,
    SERVICES,
    UNLINKED,
    backend,
    instance_is,
    l3vpn,
    linked,
    make_vrf,
    vrfs,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MODULE = "frr-bgp:bgp"
# the VRFs zebra announces: the default VRF, red and green
ZEBRA_VRFS = 3


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model and the VRF red."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    make_vrf(tgen.gears["r1"], "red", 10, "10.0.1.1")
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


def view_runs(router):
    "A check: the view green runs in the default VRF with AS 65030."

    def check():
        table = show_json(router, "show ip bgp view green json")
        got = {key: table.get(key) for key in ("vrfId", "vrfName", "localAS")}
        want = {"vrfId": 0, "vrfName": "green", "localAS": 65030}
        return None if got == want else "the view green: %s" % got

    return check


def all_run(router):
    """A check: the base instance, RED linked to red, BLUE unlinked and the
    view green run as configured."""
    checks = (
        instance_is(router, "default", {"type": "DFLT", "as": 65001}),
        instance_is(
            router, "red", linked(router, "red", routerId="10.0.1.9", **{"as": 65010})
        ),
        instance_is(router, "blue", {"vrfId": UNLINKED, "as": 65020}),
        view_runs(router),
    )

    def check():
        for one in checks:
            result = one()
            if result is not None:
                return result
        return None

    return check


def bgpd_vrfs(router):
    """How many VRFs router's bgpd holds (its memory statistics, the
    libfrr group): the default VRF and every VRF zebra announced or the
    configuration named."""
    memory = show_json(router, "show memory bgpd json")
    groups = memory.get("bgpd", {})
    for memtype in groups.get("libfrr", []) if isinstance(groups, dict) else []:
        if memtype.get("name") == "VRF":
            return memtype.get("currentAllocations")
    return None


def knows_zebra_vrfs(router):
    "A check: bgpd holds every VRF zebra announces, and no BGP instance."

    def check():
        got = bgpd_vrfs(router)
        if got != ZEBRA_VRFS:
            return "bgpd holds %s VRFs where %d were due" % (got, ZEBRA_VRFS)
        if vrfs(router):
            return "bgpd runs instances before its configuration: %s" % vrfs(router)
        return None

    return check


def configuration_first(router):
    """A check: bgpd runs the base instance and both tenants unlinked:
    it has the tree and no VRF of zebra."""
    checks = (
        instance_is(router, "default", {"type": "DFLT", "as": 65001}),
        instance_is(router, "red", {"vrfId": UNLINKED, "as": 65010}),
        instance_is(router, "blue", {"vrfId": UNLINKED, "as": 65020}),
    )

    def check():
        for one in checks:
            result = one()
            if result is not None:
                return result
        return None

    return check


#
# The barrier: a lock on running that holds up the init of a backend
#


def running_locked(router):
    "Whether the legacy CLI holds the lock on mgmtd's running datastore."
    datastore = None
    for line in router.vtysh_cmd("show mgmt datastore all").splitlines():
        words = line.split()
        if words[:1] == ["DS:"]:
            datastore = words[1:2]
        elif datastore == ["running"] and words[:1] == ["Locked:"]:
            if "legacy-cli" in words:
                return words[1] == "True"
    return False


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_running_locked(router):
    return None if running_locked(router) else "running is not locked"


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_exited(popen):
    return None if popen.poll() is not None else "pid %d still runs" % popen.pid


@contextlib.contextmanager
def barrier(router):
    """Hold up the init of every backend that connects to mgmtd meanwhile
    (as in bgp_model_instance/test_bgp_model_mgmtd_loss.py): a vtysh that
    talks to mgmtd alone holds `configure terminal file-lock` from a pipe
    that stays open, and the init of a backend needs the locks on running.
    The end of its input ends vtysh and releases the locks."""
    vtysh = router.net.popen(
        ["vtysh", "-d", "mgmtd"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        vtysh.stdin.write("configure terminal file-lock\n")
        vtysh.stdin.flush()
        assert wait_running_locked(router) is None, "the barrier holds no lock"
        yield
    finally:
        vtysh.stdin.close()
        if wait_exited(vtysh) is not None:
            vtysh.kill()


def start(router, names):
    "Start the daemons names of router: they take only what mgmtd sends them."
    error = router.net.startRouterDaemons(names, replay_config=False)
    assert error == "", "%s: starting %s: %s" % (router.name, names, error)


def test_the_configuration_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edit_ok(
        r1,
        "merge",
        BGP,
        {
            MODULE: {
                "autonomous-system": 65001,
                "view": [{"name": "green", "autonomous-system": 65030}],
            }
        },
    )
    edit_ok(
        r1,
        "merge",
        SERVICES,
        l3vpn("RED", "red", {"autonomous-system": 65010, "router-id": "10.0.1.9"}),
    )
    edit_ok(r1, "merge", SERVICES, l3vpn("BLUE", "blue", {"autonomous-system": 65020}))
    # a VRF of the view's name, after the view
    make_vrf(r1, "green", 11, "10.0.2.1")
    wait_for(all_run(r1), "the configuration does not run")


def test_zebra_reaches_the_new_bgpd_first(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    with barrier(r1):
        r1.net.killRouterDaemons(["bgpd"])
        wait_for(backend(r1, present=False), "bgpd did not stop")
        start(r1, ["bgpd"])
        wait_for(knows_zebra_vrfs(r1), "bgpd does not know zebra's VRFs")
    wait_for(backend(r1), "bgpd did not take the configuration")
    wait_for(all_run(r1), "the configuration does not run after zebra came first")


def test_mgmtd_reaches_the_new_bgpd_first(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd", "zebra"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    start(r1, ["bgpd"])
    wait_for(backend(r1), "bgpd did not take the configuration")
    wait_for(configuration_first(r1), "bgpd does not run the tree without zebra")
    start(r1, ["zebra"])
    wait_for(
        all_run(r1),
        "the configuration does not run after mgmtd came first",
        count=120,
    )


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
