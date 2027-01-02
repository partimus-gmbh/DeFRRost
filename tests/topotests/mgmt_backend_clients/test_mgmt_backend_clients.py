#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Each daemon is a backend of mgmtd through one client, and mgmtd's xpath
registry shows what it subscribes to: its configuration, operational
state and RPC paths, each daemon with exactly the paths below. Every
client subscribes to the access lists, the policies and the key chains
where its process loads their module, the profile of defaults,
host and logging, and takes the logging RPCs, also a daemon with no paths
of its own and one whose file mgmtd does not read. Every client gets its
first configuration.

r1 runs mgmtd, zebra, staticd, bgpd --model, vrrpd, ospfd, ospf6d, isisd,
bfdd, pbrd and sharpd.
"""

import os

import pytest
from lib.mgmt_edit import config_loads_ok
from lib.policy_statements import ACCESS_LISTS as FILTER
from lib.policy_statements import ROOT as POLICY
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bfdd,
    pytest.mark.bgpd,
    pytest.mark.isisd,
    pytest.mark.mgmtd,
    pytest.mark.ospf6d,
    pytest.mark.ospfd,
    pytest.mark.pbrd,
    pytest.mark.sharpd,
    pytest.mark.staticd,
    pytest.mark.vrrpd,
]

CWD = os.path.dirname(os.path.realpath(__file__))

EXTRA = [
    ("bgpd", "--model"),
    "vrrpd",
    "ospfd",
    "ospf6d",
    "isisd",
    "bfdd",
    "pbrd",
    "sharpd",
]

DEFAULTS = "/frr-defaults:defaults"
SYSTEM = "/frr-system:system"
FRR_KEY_CHAINS = "/frr-key-chain:key-chains"
SERVICES = "/frr-services:services"
VRF = "/frr-vrf:vrf"
STATICD = (
    "/frr-routing:routing/control-plane-protocols/control-plane-protocol"
    "/frr-staticd:staticd"
)

# What each daemon subscribes to, by kind of path
EXPECTED = {
    "zebra": {
        "config": {
            "/frr-affinity-map:lib",
            FILTER,
            SYSTEM,
            POLICY,
            VRF + "/linux-vrf",
            "/frr-router:router",
            "/frr-interface:lib",
            "/frr-vrf:lib",
            VRF,
            SERVICES,
            DEFAULTS,
        },
        "oper": {
            "/frr-backend:clients",
            "/frr-interface:lib/interface",
            "/frr-vrf:lib/vrf",
            VRF,
            "/frr-router:router",
            SERVICES,
        },
        "rpc": {"/frr-system"},
    },
    "staticd": {
        "config": {
            SYSTEM,
            FILTER,
            "/frr-vrf:lib",
            "/frr-interface:lib",
            STATICD,
            VRF + "/linux-vrf",
            VRF + "/frr-static:static-routes",
            "/frr-bfd:bfd/profile",
            FRR_KEY_CHAINS,
            DEFAULTS,
        },
        "oper": {"/frr-backend:clients"},
        "rpc": {"/frr-system"},
    },
    "bgpd": {
        "config": {
            SYSTEM,
            "/frr-bgp:bgp",
            FILTER,
            POLICY,
            VRF + "/linux-vrf",
            VRF + "/type",
            VRF + "/frr-bgp:bgp",
            VRF + "/frr-services:l3vpn",
            SERVICES + "/evpn",
            SERVICES + "/domain",
            # what a segment's routes say and how its forwarder is elected,
            # the port is zebra's
            SERVICES + "/ethernet-segment/esi",
            SERVICES + "/ethernet-segment/mode",
            SERVICES + "/ethernet-segment/admin-state",
            SERVICES + "/ethernet-segment/df-election",
            SERVICES + "/vpls/vrf",
            SERVICES + "/vpls/domain",
            "/frr-bfd:bfd/profile",
            FRR_KEY_CHAINS,
            DEFAULTS,
        },
        "rpc": {"/frr-system"},
    },
    "vrrpd": {
        "config": {
            FILTER,
            DEFAULTS,
            SYSTEM,
            "/frr-interface:lib",
            VRF + "/type",
            VRF + "/linux-vrf",
            SERVICES + "/vpls/vrf",
            SERVICES + "/vpls/irb",
        },
        "oper": {"/frr-interface:lib/interface/frr-vrrpd:vrrp"},
        "rpc": {"/frr-system"},
    },
    "ospfd": {
        "config": {
            FILTER,
            POLICY,
            VRF + "/linux-vrf",
            DEFAULTS,
            SYSTEM,
            FRR_KEY_CHAINS,
        },
        "rpc": {"/frr-system"},
    },
    "ospf6d": {
        "config": {
            FILTER,
            POLICY,
            VRF + "/linux-vrf",
            DEFAULTS,
            SYSTEM,
            FRR_KEY_CHAINS,
        },
        "rpc": {"/frr-system"},
    },
    "isisd": {
        "config": {
            FILTER,
            POLICY,
            DEFAULTS,
            SYSTEM,
            "/frr-isisd:isis",
            "/frr-interface:lib",
            VRF + "/linux-vrf",
            FRR_KEY_CHAINS,
            "/frr-affinity-map:lib",
        },
        "oper": {
            "/frr-isisd:isis",
            "/frr-interface:lib/interface/state/frr-isisd:isis",
        },
        "rpc": {"/frr-system"},
    },
    "bfdd": {
        "config": {
            FILTER,
            DEFAULTS,
            SYSTEM,
            "/frr-bfd:bfd",
            VRF + "/linux-vrf",
            VRF + "/frr-bfd:bfd",
            FRR_KEY_CHAINS,
        },
        "oper": {"/frr-bfd:bfd", VRF + "/frr-bfd:bfd"},
        "rpc": {"/frr-system"},
    },
    "pbrd": {
        "config": {FILTER, DEFAULTS, SYSTEM},
        "rpc": {"/frr-system"},
    },
    "sharpd": {
        "config": {FILTER, DEFAULTS, SYSTEM},
        "rpc": {"/frr-system"},
    },
}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=EXTRA
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def registry(node):
    """mgmtd's xpath registry: {client: {kind: set of xpaths}} for the kinds
    config, oper and rpc."""
    out = node.vtysh_cmd("show mgmt backend-yang-xpath-registry")
    regs = {}
    for line in out.splitlines():
        kind, sep, rest = line.partition(": ")
        if not sep or kind not in ("config", "oper", "rpc"):
            continue
        xpath, _, names = (rest.rstrip() + " ").partition(": ")
        for name in names.split("|"):
            if name.strip():
                regs.setdefault(name.strip(), {}).setdefault(kind, set()).add(xpath)
    return regs


@retry(retry_timeout=60, retry_sleep=1)
def wait_initial_config(node):
    "Every daemon of EXPECTED is connected and has its first configuration."
    out = node.vtysh_cmd("show mgmt backend-adapter all json", isjson=True)
    states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
    missing = {d: states.get(d) for d in EXPECTED if states.get(d) != "sent"}
    assert not missing, "initial configuration not done: %s (all: %s)" % (
        missing,
        states,
    )


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_initial_config(r1)


@pytest.mark.parametrize("daemon", sorted(EXPECTED))
def test_subscriptions(tgen, daemon):
    "daemon subscribes to the paths of EXPECTED and to no other."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    have = registry(tgen.gears["r1"]).get(daemon, {})
    want = EXPECTED[daemon]
    wrong = {
        kind: {
            "more": sorted(have.get(kind, set()) - want.get(kind, set())),
            "missing": sorted(want.get(kind, set()) - have.get(kind, set())),
        }
        for kind in ("config", "oper", "rpc")
        if have.get(kind, set()) != want.get(kind, set())
    }
    assert not wrong, "%s: %s" % (daemon, wrong)
