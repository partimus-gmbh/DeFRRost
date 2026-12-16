#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Each daemon is a backend of mgmtd through one client, and mgmtd's xpath
registry shows what it subscribes to: its configuration, operational
state and RPC paths, each daemon with exactly the paths below. Every
client subscribes to the access- and prefix-lists, the route-maps and the
key chains where its process loads their module, the profile of defaults,
host and logging, and takes the logging RPCs, also a daemon with no paths
of its own and one whose file mgmtd does not read. Every client gets its
first configuration.

r1 runs mgmtd, zebra, staticd, bgpd --model, vrrpd, ospfd, ospf6d, isisd,
bfdd, pbrd and sharpd.
"""

import os

import pytest
from lib.mgmt_edit import config_loads_ok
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
FILTER = "/frr-filter:lib"
ROUTE_MAP = "/frr-route-map:lib"
HOST = "/frr-host:host"
SYSTEM = "/frr-system:system"
LOGGING = "/frr-logging:logging"
KEY_CHAINS = "/ietf-key-chain:key-chains"
FRR_KEY_CHAINS = "/frr-key-chain:key-chains"
SERVICES = "/frr-services:services"
L3VPN = SERVICES + "/l3vpn"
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
            "/frr-host:host",
            SYSTEM,
            "/frr-logging:logging",
            ROUTE_MAP,
            "/frr-router:router",
            "/frr-interface:lib",
            "/frr-vrf:lib",
            SERVICES,
            DEFAULTS,
        },
        "oper": {
            "/frr-backend:clients",
            "/frr-interface:lib/interface",
            "/frr-vrf:lib/vrf",
            "/frr-router:router",
            SERVICES,
        },
        "rpc": {"/frr-logging"},
    },
    "staticd": {
        "config": {
            "/frr-host:host",
            SYSTEM,
            "/frr-logging:logging",
            FILTER,
            "/frr-vrf:lib",
            "/frr-interface:lib",
            STATICD,
            DEFAULTS,
        },
        "oper": {"/frr-backend:clients"},
        "rpc": {"/frr-logging"},
    },
    "bgpd": {
        "config": {
            "/frr-host:host",
            SYSTEM,
            "/frr-logging:logging",
            "/frr-bgp:bgp",
            "/frr-bgp-policy:bgp-policy",
            FILTER,
            ROUTE_MAP,
            L3VPN + "/vrf",
            L3VPN + "/frr-bgp:bgp",
            SERVICES + "/evpn",
            SERVICES + "/domain",
            L3VPN + "/evpn",
            L3VPN + "/domain",
            L3VPN + "/vpls/domain",
            "/frr-bfd:bfd/profile",
            "/ietf-key-chain:key-chains",
            FRR_KEY_CHAINS,
            DEFAULTS,
        },
        "rpc": {"/frr-logging"},
    },
    "vrrpd": {
        "config": {
            FILTER,
            DEFAULTS,
            "/frr-host:host",
            SYSTEM,
            "/frr-logging:logging",
            "/frr-interface:lib",
            L3VPN + "/vrf",
            L3VPN + "/vpls/irb",
        },
        "oper": {"/frr-interface:lib/interface/frr-vrrpd:vrrp"},
        "rpc": {"/frr-logging"},
    },
    "ospfd": {
        "config": {
            FILTER,
            ROUTE_MAP,
            DEFAULTS,
            HOST,
            SYSTEM,
            LOGGING,
            KEY_CHAINS,
            FRR_KEY_CHAINS,
        },
        "rpc": {"/frr-logging"},
    },
    "ospf6d": {
        "config": {
            FILTER,
            ROUTE_MAP,
            DEFAULTS,
            HOST,
            SYSTEM,
            LOGGING,
            KEY_CHAINS,
            FRR_KEY_CHAINS,
        },
        "rpc": {"/frr-logging"},
    },
    "isisd": {
        "config": {
            FILTER,
            ROUTE_MAP,
            DEFAULTS,
            "/frr-host:host",
            SYSTEM,
            "/frr-logging:logging",
            "/frr-isisd:isis",
            "/frr-interface:lib",
            "/ietf-key-chain:key-chains",
            FRR_KEY_CHAINS,
            "/frr-affinity-map:lib",
        },
        "oper": {
            "/frr-isisd:isis",
            "/frr-interface:lib/interface/state/frr-isisd:isis",
        },
        "rpc": {"/frr-logging"},
    },
    "bfdd": {
        "config": {
            FILTER,
            DEFAULTS,
            "/frr-host:host",
            SYSTEM,
            "/frr-logging:logging",
            "/frr-bfd:bfd",
            L3VPN + "/vrf",
            L3VPN + "/frr-bfd:bfd",
            "/ietf-key-chain:key-chains",
            FRR_KEY_CHAINS,
        },
        "oper": {"/frr-bfd:bfd", L3VPN + "/frr-bfd:bfd"},
        "rpc": {"/frr-logging"},
    },
    "pbrd": {
        "config": {FILTER, DEFAULTS, HOST, SYSTEM, LOGGING},
        "rpc": {"/frr-logging"},
    },
    "sharpd": {
        "config": {FILTER, DEFAULTS, HOST, SYSTEM, LOGGING},
        "rpc": {"/frr-logging"},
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
