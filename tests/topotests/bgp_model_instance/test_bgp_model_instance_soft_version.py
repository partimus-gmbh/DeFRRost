#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The instance's software-version flags from neighbor-defaults, by the rule
of the neighbors (bgp_model_soft_version_flags(), bgpd/bgp_model.c): the
capability off sets neither flag, on sets the new encoding with
latest-encoding and the old one without, never both.

r1 runs bgpd in model mode (bgpd --model). A model bgpd reads the two
flags of the instance nowhere but in what it shows (a configured neighbor
takes its own from the tree, bgpd/bgp_model_neighbor.c): the test reads
the classic lines of `show bgp state-text`, which print each flag that
differs from the profile's default ("traditional" here: both off).

"""

import pytest
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
CAPABILITY = BGP + "/neighbor-defaults/capability"

# The classic lines of the two flags (bgp_config_write(), bgpd/bgp_vty.c)
OLD = "bgp default software-version-capability"
NEW = "bgp default software-version-capability latest-encoding"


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
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_instance(router):
    out = router.vtysh_cmd("show bgp state-text")
    return None if "router bgp 65001" in out else "bgpd shows no instance: %s" % out


def soft_version_lines(router):
    "The lines of the two flags that bgpd shows, in its order."
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines() if line.strip() in (OLD, NEW)]


def capability(on, latest):
    """The capability container of neighbor-defaults with the two leaves,
    None for a leaf that is not written."""
    leaves = {}
    if on is not None:
        leaves["software-version"] = on
    if latest is not None:
        leaves["software-version-latest-encoding"] = latest
    return {"neighbor-defaults": {"capability": leaves}}


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    assert wait_backend(r1) is None
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert wait_instance(r1) is None
    assert soft_version_lines(r1) == [], "a flag is set before any commit"


# (software-version, latest-encoding, the flags bgpd shows); None: not
# written. Each case starts from neither leaf written.
CASES = [
    (True, None, [OLD]),
    (True, False, [OLD]),
    (True, True, [NEW]),
    (False, True, []),
    (None, True, []),
    (False, False, []),
    (False, None, []),
    (None, False, []),
]

IDS = [
    "on",
    "on-old-encoding",
    "on-latest-encoding",
    "off-latest-encoding",
    "unset-latest-encoding",
    "off-old-encoding",
    "off",
    "unset-old-encoding",
]


@pytest.mark.parametrize("on,latest,lines", CASES, ids=IDS)
def test_the_flags_follow_from_both_leaves(tgen, on, latest, lines):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: capability(on, latest)})
    assert soft_version_lines(r1) == lines, (on, latest)
    edit_ok(r1, "remove", CAPABILITY + "/software-version")
    edit_ok(r1, "remove", CAPABILITY + "/software-version-latest-encoding")
    assert soft_version_lines(r1) == [], "the flags stay after both leaves went"


def test_latest_encoding_turns_the_old_flag_into_the_new(tgen):
    """The capability on, then the latest encoding added and removed: the
    one flag moves, the other goes, in one commit each."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: capability(True, None)})
    assert soft_version_lines(r1) == [OLD]
    edit_ok(r1, "merge", BGP, {MODULE: capability(None, True)})
    assert soft_version_lines(r1) == [NEW]
    edit_ok(r1, "remove", CAPABILITY + "/software-version-latest-encoding")
    assert soft_version_lines(r1) == [OLD]
    edit_ok(r1, "remove", CAPABILITY + "/software-version")
    assert soft_version_lines(r1) == []
