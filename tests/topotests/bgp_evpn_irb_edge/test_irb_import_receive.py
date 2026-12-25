#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The rules of the import beside the tenant's setting for MAC/IP routes
(rt2-irb-model receive).

strip-symmetric: the tenant has no host route of a peer, in whatever form it
comes, and its IP prefix routes as before. accept-symmetric, and a node that
sets nothing: the tenant has the host routes it can forward by, and no other.

Routes and checks: irb_import_common.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import expect, set_setting
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    check_neigh,
)
from irb_import_common import (
    GRE,
    L2VNI,
    check_tenant,
    host_route,
    leaf2,
    mac_of,
    new_hosts,
    new_prefixes,
    offer,
    prefix_of,
    prefix_route,
    soon,
)

RECEIVE = "rt2-irb-model/receive"


@pytest.fixture
def receive():
    "receive(value) is the domain's setting on leaf2, None: unset."

    def bind(value):
        set_setting(leaf2(), RECEIVE, value, "domain")

    yield bind
    bind(None)


@pytest.mark.parametrize(
    "form",
    [
        pytest.param({"label2": None}, id="one-label"),
        pytest.param({"label2": 0}, id="second-label-zero"),
        pytest.param({"rmac": None}, id="no-router-mac"),
        pytest.param({"encaps": (GRE,)}, id="gre-alone"),
    ],
)
@pytest.mark.parametrize("value", ["accept-symmetric", None], ids=["accept", "unset"])
def test_form_after_strip_symmetric(receive, form, value):
    """While the tenant strips there is neither host, and the prefix is
    there. When it accepts again, the host it can use comes back alone."""
    receive("strip-symmetric")
    usable, other = new_hosts(), new_hosts()
    prefixes = new_prefixes()
    routes = [host_route(*host) for host in usable]
    routes += [host_route(*host, **form) for host in other]
    routes += [prefix_route(prefix) for prefix in prefixes]
    offer(routes, marker=False)
    for number, ip in usable + other:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    for prefix in prefixes:
        expect(check_tenant, prefix, True)
    for _, ip in usable + other:
        soon(check_tenant, prefix_of(ip), False)

    receive(value)
    for _, ip in usable:
        expect(check_tenant, prefix_of(ip), True)
    for prefix in prefixes:
        expect(check_tenant, prefix, True)
    for _, ip in other:
        soon(check_tenant, prefix_of(ip), False)


@pytest.mark.parametrize(
    "form",
    [
        pytest.param({"rmac": None}, id="no-router-mac"),
        pytest.param({"label": 0}, id="label-zero"),
        pytest.param({"encaps": (GRE,)}, id="gre-alone"),
    ],
)
def test_prefix_while_the_tenant_strips(receive, form):
    "strip-symmetric is about MAC/IP routes: a prefix is refused by its own form."
    receive("strip-symmetric")
    good, bad = new_prefixes(), new_prefixes()
    offer(
        [prefix_route(p) for p in good] + [prefix_route(p, **form) for p in bad],
        marker=False,
    )
    for prefix in good:
        expect(check_tenant, prefix, True)
    for prefix in bad:
        soon(check_tenant, prefix, False)
