#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The profile of defaults, the leaf /frr-defaults:defaults/profile, across
restarts.

r1 runs bgpd in model mode (bgpd --model) and zebra (profile_lib.py says
how each is read).
- write memory puts the leaf into the YANG section of frr.conf, and a
  restart of every daemon reads it again: bgpd and zebra hold datacenter.
- mgmtd restarting alone with a file without the leaf: the backends that
  outlive it (zebra) are back on traditional, as is the bgpd that follows
  the new mgmtd. A backend replaces the profile on its first configuration
  of a connection, it does not keep what the old mgmtd gave it.
"""

import json
import os
import re
import sys

import pytest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from profile_lib import (
    DIVIDER,
    FRR_CONF,
    instances_ok,
    running_profile,
    set_profile,
    wait_bgpd,
    write_conf,
    zebra_ok,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=30)
def wait_backends(router, names):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    missing = [name for name in names if name not in out]
    return None if not missing else "no backend %s: %s" % (missing, out)


def saved_section(router):
    "The data of the YANG section of the saved frr.conf, {} without one."
    saved = router.cmd_raises("cat " + FRR_CONF)
    text, divider, data = saved.partition("\n" + DIVIDER + "\n")
    return json.loads(data) if divider else {}


def test_written_back_and_read_after_a_restart(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backends(r1, ["bgpd", "zebra"]) is None
    instances_ok(r1)
    set_profile(r1, "datacenter")
    assert wait_bgpd(r1, "datacenter") is None
    zebra_ok(r1, "datacenter")

    assert "[OK]" in r1.vtysh_cmd("write memory")
    # JSON names an identity of the leaf's own module without its prefix
    data = saved_section(r1)
    saved = data.get("frr-defaults:defaults", {}).get("profile", "")
    assert saved.split(":")[-1] == "datacenter", data

    r1.stop()
    r1.start()
    config_loads_ok(r1)
    assert wait_backends(r1, ["bgpd", "zebra"]) is None
    assert running_profile(r1) == "datacenter"
    assert wait_bgpd(r1, "datacenter") is None
    zebra_ok(r1, "datacenter")


def profile_applied(router, offset):
    "The profile values zebra's callbacks applied after offset of its log."
    with open(os.path.join(router.gearlogdir, "zebra.log"), "rb") as log:
        log.seek(offset)
        text = log.read().decode("utf-8", "replace")
    found = re.findall(
        r"event \[apply\] op \[\w+\] xpath \[/frr-defaults:defaults/profile\] "
        r"value \[([^\]]*)\]",
        text,
    )
    return [value.split(":")[-1] for value in found]


def test_mgmtd_restarting_alone_with_the_leaf(tgen):
    """zebra holds datacenter, mgmtd restarts with the leaf datacenter in
    its file: zebra, which lives on, never applies another profile."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert running_profile(r1) == "datacenter"
    zebra_ok(r1, "datacenter")
    r1.vtysh_cmd("debug northbound callbacks configuration", daemon="zebra")
    offset = os.path.getsize(os.path.join(r1.gearlogdir, "zebra.log"))

    r1.net.killRouterDaemons(["mgmtd"])
    r1.net.killRouterDaemons(["bgpd"])
    error = r1.net.startRouterDaemons(["mgmtd", "bgpd"])
    assert error == "", error
    config_loads_ok(r1)
    assert wait_backends(r1, ["bgpd", "zebra"]) is None
    assert running_profile(r1) == "datacenter"
    assert wait_bgpd(r1, "datacenter") is None
    zebra_ok(r1, "datacenter")
    applied = profile_applied(r1, offset)
    r1.vtysh_cmd("no debug northbound callbacks configuration", daemon="zebra")
    assert set(applied) <= {"datacenter"}, (
        "zebra applied the profiles %s across the restart of mgmtd" % applied
    )


def test_mgmtd_restarting_alone_without_the_leaf(tgen):
    """zebra holds datacenter, mgmtd restarts with a file without the leaf:
    zebra and the new bgpd are on traditional."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    data = saved_section(r1)
    data.pop("frr-defaults:defaults", None)
    saved = r1.cmd_raises("cat " + FRR_CONF)
    text = saved.partition("\n" + DIVIDER + "\n")[0]
    write_conf(r1, text + "\n" + DIVIDER + "\n" + json.dumps(data, indent=2) + "\n")
    zebra_ok(r1, "datacenter")

    # a bgpd in model mode ends with its mgmtd, the next one follows the new
    r1.net.killRouterDaemons(["mgmtd"])
    r1.net.killRouterDaemons(["bgpd"])
    error = r1.net.startRouterDaemons(["mgmtd", "bgpd"])
    assert error == "", error
    config_loads_ok(r1)
    assert wait_backends(r1, ["bgpd", "zebra"]) is None
    assert running_profile(r1) is None
    assert wait_bgpd(r1, "traditional") is None
    zebra_ok(r1, "traditional")
