#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The commits of frr-static that mgmtd refuses, as a user of the MD-CLI
sees them: a source-specific route from a source prefix of length 0,
SRv6 on a next hop of a multicast route, a BFD source of 0.0.0.0 or ::,
two routes over one BFD session with two profiles, and two BFD tuples of
one gateway that bfdd can take for one session. Each refusal leaves the
configuration as it was.

r1 has 10.0.1.1/24 and 2001:db8:1::1/64 on r1-eth0, 10.0.2.1/24 on r1-eth1.
"""

import os

import pytest
from lib.mgmt_edit import (
    datastore,
    edit_ok,
    edits_ok,
    edits_refused,
    vrf_edits,
    vrf_entries,
    vrf_list_edits,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.bfdd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

VRF = "/frr-vrf:vrf"
BFD = "/frr-bfd:bfd"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",), "s2": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd", "bfdd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def static(tree):
    "The vrf entry default with the static routes tree."
    return {"frr-vrf:vrf": [{"name": "default", "frr-static:static-routes": tree}]}


def refused(node, tree, message, profiles=None):
    """A commit of the static routes tree, with the BFD profiles named
    in profiles made first, is refused with message and changes nothing."""
    if datastore(node, "running", VRF):
        edits_ok(node, vrf_list_edits(vrf_entries(node), []))
    if datastore(node, "running", BFD):
        edit_ok(node, "delete", BFD)
    if profiles:
        edit_ok(
            node,
            "merge",
            BFD,
            {"frr-bfd:bfd": {"profile": [{"name": n} for n in profiles]}},
        )
    edits_refused(node, vrf_edits("merge", static(tree)), message, [VRF])


def test_source_prefix_of_length_0(tgen):
    refused(
        tgen.gears["r1"],
        {
            "source-specific-route": [
                {
                    "prefix": "2001:db8:5::/48",
                    "source-prefix": "::/0",
                    "gateway": [{"address": "2001:db8:1::2"}],
                }
            ]
        },
        "A source-specific route has a source prefix of length 1 or more.",
    )


def test_srv6_on_a_multicast_route(tgen):
    refused(
        tgen.gears["r1"],
        {
            "multicast-route": [
                {
                    "prefix": "10.70.0.0/16",
                    "gateway": [
                        {"address": "10.0.1.2", "srv6": {"segment": ["2001:db8::1"]}}
                    ],
                }
            ]
        },
        "A multicast route takes no SRv6 encapsulation.",
    )


@pytest.mark.parametrize(
    "gateway,source",
    [("10.0.1.2", "0.0.0.0"), ("2001:db8:1::2", "::")],
    ids=["ipv4", "ipv6"],
)
def test_unspecified_bfd_source(tgen, gateway, source):
    prefix = "2001:db8:6::/48" if ":" in gateway else "10.71.0.0/16"
    refused(
        tgen.gears["r1"],
        {
            "route": [
                {
                    "prefix": prefix,
                    "gateway": [
                        {"address": gateway, "bfd": {"source-address": source}}
                    ],
                }
            ]
        },
        "The source address of a BFD session is not 0.0.0.0 or ::.",
    )


def test_one_session_two_profiles(tgen):
    refused(
        tgen.gears["r1"],
        {
            "route": [
                {
                    "prefix": "10.72.0.0/16",
                    "gateway": [{"address": "10.0.1.2", "bfd": {"profile": "P"}}],
                },
                {
                    "prefix": "10.73.0.0/16",
                    "gateway": [{"address": "10.0.1.2", "bfd": {"profile": "Q"}}],
                },
            ]
        },
        "are one BFD session to 10.0.1.2 in VRF default with a different profile",
        profiles=["P", "Q"],
    )


def test_two_tuples_that_overlap(tgen):
    refused(
        tgen.gears["r1"],
        {
            "route": [
                {
                    "prefix": "10.74.0.0/16",
                    "gateway": [{"address": "10.0.1.2", "bfd": {}}],
                },
                {
                    "prefix": "10.75.0.0/16",
                    "gateway-on-interface": [
                        {"address": "10.0.1.2", "interface": "r1-eth0", "bfd": {}}
                    ],
                },
            ]
        },
        "can be one BFD session to 10.0.1.2 in VRF default: the interface is unset",
    )


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
