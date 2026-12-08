#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The rules of the transport, BFD and password leaves of the model's
neighbors (bgpd/bgp_model_rules.c), refused by mgmtd with bgpd running
and with bgpd stopped, on resolved values:

- tcp-md5-password of at most 80 bytes: 41 two-byte characters (82
  bytes, which the YANG takes as 41 characters), from the neighbor and
  from its peer-group;
- bfd/profile of at most 63 bytes: 32 two-byte characters, also while
  BFD is not enabled;
- transport/ip-transparent only with a source, from any layer.

Each refused commit leaves running, candidate and what bgpd holds as
they were (show bgp state-text).
"""

import pytest
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# The instance of the default VRF: the BGP of l3vpn default.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"

# The texts of bgpd/bgp_model_rules.c.
PASSWORD = (
    "tcp-md5-password has 82 bytes: a TCP MD5 key holds at most 80 bytes of UTF-8"
)
PROFILE = (
    "bfd/profile has 64 bytes: bgpd holds a BFD profile name of at most 63 bytes "
    "of UTF-8"
)
TRANSPARENT = (
    "transport/ip-transparent needs transport/source-address or "
    "transport/source-interface"
)

# What the refusals build on: G with remote-as and its member 192.0.2.2.
BASE = {
    "autonomous-system": 65001,
    "peer-group": [{"name": "G", "remote-as": "external"}],
    "neighbor": [{"address": "192.0.2.2", "peer-group": "G"}],
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        "frr-refused.conf", extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def adapters(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


@retry(retry_timeout=30)
def wait_backend(router):
    out = adapters(router)
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_no_backend(router):
    out = adapters(router)
    return None if "bgpd" not in out else "bgpd is still a backend of mgmtd: %s" % out


def state_text(router):
    return router.vtysh_cmd("show bgp state-text")


@retry(retry_timeout=30)
def wait_instance(router):
    out = state_text(router)
    return None if "router bgp 65001" in out else "bgpd shows no instance: %s" % out


def state_unchanged(router, before):
    """A check for edit_refused(): bgpd's state text is before. It asserts
    by itself."""

    def check():
        after = state_text(router)
        assert after == before, "bgpd's state changed: %s -> %s" % (before, after)

    return check


def neighbor(**leaves):
    "The neighbor 192.0.2.3 with remote-as and leaves, as a list of the instance."
    entry = {"address": "192.0.2.3", "remote-as": 65003}
    entry.update(leaves)
    return [entry]


def group(**leaves):
    "The peer-group G with leaves, as a list of the instance."
    entry = {"name": "G"}
    entry.update(leaves)
    return [entry]


REFUSED = [
    (
        {"neighbor": neighbor(**{"tcp-md5-password": "é" * 41})},
        "neighbor 192.0.2.3: " + PASSWORD,
    ),
    (
        {"peer-group": group(**{"tcp-md5-password": "é" * 41})},
        "neighbor 192.0.2.2: " + PASSWORD,
    ),
    (
        {"neighbor": neighbor(bfd={"enabled": True, "profile": "é" * 32})},
        "neighbor 192.0.2.3: " + PROFILE,
    ),
    (
        {"peer-group": group(bfd={"profile": "é" * 32})},
        "neighbor 192.0.2.2: " + PROFILE,
    ),
    (
        {"neighbor": neighbor(transport={"ip-transparent": True})},
        "neighbor 192.0.2.3: " + TRANSPARENT,
    ),
    (
        {"peer-group": group(transport={"ip-transparent": True})},
        "neighbor 192.0.2.2: " + TRANSPARENT,
    ),
]

IDS = [
    "password-of-the-neighbor",
    "password-of-the-group",
    "bfd-profile-of-the-neighbor",
    "bfd-profile-of-the-group-bfd-off",
    "ip-transparent-of-the-neighbor",
    "ip-transparent-of-the-group",
]


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


def test_the_base_instance_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    edit_ok(r1, "merge", BGP, {MODULE: BASE})
    assert wait_instance(r1) is None


def test_the_limits_are_taken(tgen):
    """80 bytes of password, 63 of profile, ip-transparent with a source,
    at 192.0.2.4, which is in no group and which the refusals do not use."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        BGP,
        {
            MODULE: {
                "neighbor": [
                    {
                        "address": "192.0.2.4",
                        "remote-as": 65004,
                        "tcp-md5-password": "é" * 40,
                        "bfd": {"profile": "é" * 31 + "x"},
                        "transport": {
                            "source-address": "192.0.2.1",
                            "ip-transparent": True,
                        },
                    }
                ],
            }
        },
    )
    out = state_text(r1)
    assert " neighbor 192.0.2.4 password " + "é" * 40 in out, out


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" in adapters(r1)
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: data},
        message,
        BGP,
        unchanged=state_unchanged(r1, state_text(r1)),
    )


def test_bgpd_stops(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    assert wait_no_backend(r1) is None


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_while_bgpd_is_away(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" not in adapters(r1)
    edit_refused(r1, "merge", BGP, {MODULE: data}, message, BGP)
