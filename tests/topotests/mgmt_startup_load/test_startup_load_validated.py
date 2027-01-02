#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The backends validate the startup load of frr.conf as they validate any
other commit, while they wait for their first configuration.

A file that mgmtd's schema accepts and that a backend's own checks refuse
is refused at the load, by `vtysh -b` at the start of every daemon and by
`vtysh -b` after mgmtd restarted under zebra and staticd: vtysh exits
non-zero and says why, a refused YANG section is kept in
frr.conf.yang-rejected, running does not hold the refused content, and
every backend that holds no configuration then gets its first
configuration without it, on the connection it has: none refuses it and
reconnects. staticd, which outlived mgmtd with its route, keeps it after a
refused load, not in sync, until a load is applied. The checks:

- zebra and bgpd refuse a route-map entry that adds 0 to the metric,
- bgpd without -M rpki refuses a match on rpki: a check of what the
  process can apply, which a first configuration does not make (the
  process holds such an entry inactive),
- staticd refuses a text line that puts a blackhole and a gateway next
  hop into one ECMP group of a static route.

The same files loaded at run time by `vtysh -f` are refused the same way.
"""

import json
import os
import re
import sys

import pytest
from lib.mgmt_edit import datastore
from lib.topogen import Topogen
from lib.topotest import write_daemon_file

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    FRR_CONF,
    not_in_sync_ok,
    route_ok,
    run_ok,
    wait_connected,
    wait_first_config,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

DAEMONS = ["zebra", "staticd", "bgpd"]
DIVIDER = "yang-config json"
TEXT = "ip route 10.1.9.0/24 Null0\n!\n"
RMAP = "/frr-route-map:lib"
STATIC = "10.1.77.0/24"

ADD_ZERO = {
    "frr-route-map:lib": {
        "route-map": [
            {
                "name": "ADD-ZERO",
                "entry": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "set-action": [
                            {
                                "action": "frr-route-map:set-metric",
                                "rmap-set-action": {"add-metric": 0},
                            }
                        ],
                    }
                ],
            }
        ]
    }
}
ADD_ZERO_WHY = "Can't add zero to metric"

RPKI = {
    "frr-route-map:lib": {
        "route-map": [
            {
                "name": "RPKI",
                "entry": [
                    {
                        "sequence": 5,
                        "action": "permit",
                        "match-condition": [
                            {
                                "condition": "frr-bgp-route-map:rpki",
                                "rmap-match-condition": {
                                    "frr-bgp-route-map:rpki": "notfound"
                                },
                            }
                        ],
                    }
                ],
            }
        ]
    }
}
RPKI_WHY = "its module is not loaded: bgpd -M rpki"

MIXED_ECMP = TEXT + "ip route %s Null0\nip route %s 192.0.2.1\n" % (STATIC, STATIC)
MIXED_ECMP_WHY = "blackhole and non-blackhole nexthops"

# mgmtd's warning when a backend refused its first configuration
INIT_REFUSED = re.compile(r"Initial config of '(\w+)' failed")


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "staticd", ("bgpd", "--model")],
    )
    # the tests load frr.conf themselves
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def with_section(section):
    return TEXT + DIVIDER + "\n" + json.dumps(section, indent=2) + "\n"


def maps(router):
    "The names of the route-maps of mgmtd's running datastore."
    lib = datastore(router, "running", RMAP).get("frr-route-map:lib", {})
    return sorted(m["name"] for m in lib.get("route-map", []))


def statics(router):
    "mgmtd's running datastore below /frr-routing:routing, as text."
    return json.dumps(datastore(router, "running", "/frr-routing:routing"))


def init_refusals(router):
    "The backends whose first configuration mgmtd saw refused, in its log."
    with open(os.path.join(router.gearlogdir, "mgmtd.log"), "rb") as log:
        return INIT_REFUSED.findall(log.read().decode("utf-8", "replace"))


def refused(router, command, why):
    "command must fail and say why. Returns its output."
    status, out, err = router.net.cmd_status(command, warn=False)
    assert status != 0, "%s succeeded:\n%s%s" % (command, out, err)
    assert why in out + err, "%s does not say %r:\n%s%s" % (command, why, out, err)
    return out + err


def section_refused(router, command, path, section, why):
    """command loads path, which holds TEXT and section: the section is
    refused for why and kept in path.yang-rejected, the text is applied."""
    router.cmd("rm -f %s.yang-rejected" % path)
    write_daemon_file(router, path, with_section(section))
    before = maps(router)
    out = refused(router, command, why)
    assert "was not loaded, it is saved in %s.yang-rejected" % path in out, out
    kept = router.cmd_raises("cat %s.yang-rejected" % path)
    assert kept == DIVIDER + "\n" + json.dumps(section, indent=2) + "\n", kept
    assert maps(router) == before, "running holds a refused route-map: %s" % maps(
        router
    )
    route_ok(router)


def text_refused(router, command, path):
    "command loads path, whose text staticd refuses: running has none of it."
    write_daemon_file(router, path, MIXED_ECMP)
    refused(router, command, MIXED_ECMP_WHY)
    assert STATIC not in statics(router), statics(router)


def backends_took_running(router, daemons=DAEMONS):
    """Every backend of daemons is connected and has its first
    configuration, and mgmtd saw none refuse one."""
    wait_connected(router, daemons)
    wait_first_config(router, daemons)
    got = init_refusals(router)
    assert not got, "these refused their first configuration: %s" % got


def survivors_kept(router):
    """bgpd started with mgmtd and zebra holds nothing of mgmtd's: both take
    running. staticd outlived mgmtd with its route and keeps it, not in
    sync."""
    backends_took_running(router, ["bgpd", "zebra"])
    not_in_sync_ok(router, ["staticd"])
    route_ok(router)


def restart_mgmtd(router):
    """Stop mgmtd and start it again under zebra and staticd. bgpd --model
    ends with its connection to mgmtd, so it is stopped and started anew
    with mgmtd. Neither loads frr.conf of its own accord."""
    router.net.killRouterDaemons(["mgmtd", "bgpd"])
    error = router.net.startRouterDaemons(["mgmtd", "bgpd"], replay_config=False)
    assert error == "", "starting mgmtd and bgpd: %s" % error


def test_start_with_a_section_a_backend_refuses(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_connected(r1, DAEMONS)
    section_refused(r1, "vtysh -b", FRR_CONF, ADD_ZERO, ADD_ZERO_WHY)
    backends_took_running(r1)
    assert "ADD-ZERO" not in maps(r1)


def test_mgmtd_alone_with_a_section_bgpd_cannot_apply(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, DAEMONS)
    section_refused(r1, "vtysh -b", FRR_CONF, RPKI, RPKI_WHY)
    survivors_kept(r1)


def test_mgmtd_alone_with_a_text_staticd_refuses(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, DAEMONS)
    text_refused(r1, "vtysh -b", FRR_CONF)
    survivors_kept(r1)


def test_mgmtd_alone_with_a_file_every_backend_takes(tgen):
    """The backends that outlived mgmtd and its refused loads validate the
    whole file as their configuration, refuse nothing of it, and take
    running once it is applied."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    wait_connected(r1, DAEMONS)
    with open(os.path.join(CWD, "r1/frr.conf"), encoding="utf-8") as conf:
        write_daemon_file(r1, FRR_CONF, conf.read())
    run_ok(r1, "vtysh -b")
    backends_took_running(r1)
    assert maps(r1) == ["RM"]
    route_ok(r1)


def test_load_at_run_time(tgen):
    """The same files loaded by `vtysh -f` while the backends run on their
    configuration: refused the same way, running stays as it is."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    path = "/tmp/refused.conf"
    try:
        for section, why in ((ADD_ZERO, ADD_ZERO_WHY), (RPKI, RPKI_WHY)):
            section_refused(r1, "vtysh -f " + path, path, section, why)
            assert maps(r1) == ["RM"]
        text_refused(r1, "vtysh -f " + path, path)
        backends_took_running(r1)
    finally:
        r1.cmd("rm -f %s %s.yang-rejected" % (path, path))
