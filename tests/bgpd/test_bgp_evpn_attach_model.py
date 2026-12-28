# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnAttachModel(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_attach_model"


# The checks in the order the program prints them.
for check in [
    "a domain has one reference, on the instance it is attached to",
    "the domain is attached exactly where the tree wants it and an instance runs",
    "the attachment is that of a domain the registry has",
    "a route of the domain stands in the table of its instance alone",
    "the neighbors of an instance have the routes that stand in its table",
    "copies are made of the routes of its instance alone",
    "nothing of the domain is left in an instance that ends",
    "a commit that leaves the domain and its instance alone withdraws nothing",
    "what an old zebra said ends only where the new one does not have it",
    "bgpd and zebra agree at rest",
    "every request is answered at rest, or waits for a VRF",
    "a tenant waits for EVPN no longer than the table of its domain",
    "a tenant ends its wait behind the table of its domain",
    "a move puts off no import where EVPN is not waited for",
    "a bgpd that ends holds nothing when the registry goes",
    "a bgpd that ends takes nothing back from zebra",
    "planted, vrf default taken without a domain",
    "planted, the reference of an instance that ends kept",
    "planted, an instance that goes on left without a withdrawal",
    "planted, copies left behind",
    "planted, zebra not asked by the next attachment",
    "planted, left and taken at every commit",
    "planted, another domain over the same instance kept as this one",
    "planted, an instance taken that could not be made",
    "planted, an instance deleted outside of a commit kept",
    "planted, a waiting tenant forgotten",
    "planted, a waiting tenant asked in the middle of a move",
    "planted, an import put off by every commit that moves the domain",
    "planted, a tenant that waits for every EVPN table",
    "planted, a tenant that waits for no EVPN table",
    "planted, what a new zebra left out kept",
    "planted, what an old zebra said kept without the VRF",
    "planted, a request awaited that zebra keeps for a VRF that is gone",
    "planted, a request that zebra keeps taken for an answer without anything",
    "planted, left at the end of bgpd behind the registry",
    "planted, withdrawn at the end of bgpd",
]:
    TestBgpEvpnAttachModel.okfail(check)
