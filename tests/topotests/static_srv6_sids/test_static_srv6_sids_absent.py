#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A leaf of a static SID deleted alone: the SID becomes what a SID created
without that leaf is, in staticd and in zebra, not only in running.

A replace drops the next hop of a uA SID; native edits delete the path
entry, the behavior, the locator name and the VRF name of a SID. Each
time the old SID is withdrawn from zebra, and a replace with the start
file brings all SIDs back.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.mgmt_edit import native_edit_ok

pytestmark = [pytest.mark.staticd]

STATICD_ENTRY = (
    "/frr-routing:routing/control-plane-protocols/control-plane-protocol"
    "[type='frr-staticd:staticd'][name='staticd'][vrf='default']"
)
SID_XPATH = (
    STATICD_ENTRY
    + "/frr-staticd:staticd/segment-routing/srv6/static-sids/sid[sid='%s']"
)

UA = "fcbb:bbbb:1:fe40::/64"
UN = "fcbb:bbbb:1::/48"
DT4 = "fcbb:bbbb:1:fe10::/64"


def setup_module(mod):
    if not topotest.module_present("vrf"):
        pytest.skip("VRF kernel module is not available")

    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.run("/bin/bash {}/{}/setup.sh".format(CWD, rname))
        router.load_frr_config()
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def start_text():
    with open(os.path.join(CWD, "r1/frr.conf")) as f:
        return f.read()


def replace(router, name, text):
    "Load text as a replace of mgmtd's share: it must be committed."
    path = os.path.join(router.gearlogdir, name)
    with open(path, "w") as f:
        f.write(text)
    out = router.cmd('vtysh --load-mgmtd-replace -f %s 2>&1; echo "rc=$?"' % path)
    logger.info("replace %s:\n%s", name, out)
    lines = out.rstrip().splitlines()
    assert lines[-1] == "rc=0", out
    got = [line.strip() for line in lines if "load-answer" in line]
    assert got == ["load-answer committed"], out


def running_sid(router, sid):
    out = router.vtysh_cmd(
        "show mgmt datastore-contents running xpath %s json" % (SID_XPATH % sid)
    )
    return out


def static_route(router, prefix):
    output = json.loads(router.vtysh_cmd("show ipv6 route static json"))
    return output.get(prefix, [])


def expect(router, check, what):
    _, result = topotest.run_and_expect(check, None, count=15, wait=1)
    assert result is None, "%s: %s" % (what, result)


def expect_not_installed(router, prefix):
    def check():
        routes = static_route(router, prefix)
        if any(r.get("installed") for r in routes):
            return "zebra still has %s installed: %s" % (prefix, routes)
        return None

    expect(router, check, "the SID should be withdrawn")


def expect_installed(router, prefix):
    def check():
        routes = static_route(router, prefix)
        if any(r.get("installed") for r in routes):
            return None
        return "%s is not installed: %s" % (prefix, routes)

    expect(router, check, "the SID should be installed")


def sid_manager_context(router, prefix):
    output = json.loads(router.vtysh_cmd("show segment-routing srv6 sid json"))
    info = output.get(prefix.split("/")[0])
    return None if info is None else info.get("context", {})


def restore(router):
    replace(router, "restore.conf", start_text())
    for prefix in (UA, UN, DT4):
        expect_installed(router, prefix)


def test_start():
    router = get_topogen().gears["r1"]
    for prefix in (UA, UN, DT4):
        expect_installed(router, prefix)


def test_replace_without_next_hop():
    """uA with interface and next hop, then a replace without the next
    hop: zebra no longer has the SID bound to that next hop."""
    router = get_topogen().gears["r1"]
    text = start_text()
    line = "sid %s locator MAIN behavior uA interface sr0 nexthop 2001::2" % UA
    assert line in text
    replace(router, "absent-nh.conf", text.replace(" nexthop 2001::2", ""))
    assert "2001::2" not in running_sid(router, UA)

    def check():
        for route in static_route(router, UA):
            for nh in route.get("nexthops", []):
                if nh.get("seg6localContext", {}).get("nh6") == "2001::2":
                    return "zebra still has %s via 2001::2: %s" % (UA, nh)
        return None

    expect(router, check, "the next hop should be gone")
    restore(router)


def test_delete_path_entry():
    "The path entry of a uA SID goes: without its interface it is withdrawn."
    router = get_topogen().gears["r1"]
    native_edit_ok(router, "delete", (SID_XPATH % UA) + "/paths[path-index='0']")
    assert "sr0" not in running_sid(router, UA)
    expect_not_installed(router, UA)
    restore(router)


def test_delete_behavior():
    "A SID without a behavior is not installed."
    router = get_topogen().gears["r1"]
    native_edit_ok(router, "delete", (SID_XPATH % UN) + "/behavior")
    assert "behavior" not in running_sid(router, UN)
    expect_not_installed(router, UN)
    restore(router)


def test_delete_locator_name():
    "A SID without a locator is not installed."
    router = get_topogen().gears["r1"]
    native_edit_ok(router, "delete", (SID_XPATH % UN) + "/locator-name")
    assert "locator-name" not in running_sid(router, UN)
    expect_not_installed(router, UN)
    restore(router)


def test_delete_vrf_name():
    """A uDT4 SID loses its VRF: it is no longer bound to Vrf10 in zebra
    and not installed (no VRF to decapsulate into)."""
    router = get_topogen().gears["r1"]
    assert (sid_manager_context(router, DT4) or {}).get("vrfName") == "Vrf10"
    native_edit_ok(router, "delete", (SID_XPATH % DT4) + "/vrf-name")
    assert "Vrf10" not in running_sid(router, DT4)
    expect_not_installed(router, DT4)

    def check():
        ctx = sid_manager_context(router, DT4)
        if ctx and ctx.get("vrfName") == "Vrf10":
            return "zebra still binds %s to Vrf10: %s" % (DT4, ctx)
        return None

    expect(router, check, "the VRF binding should be gone")
    restore(router)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
