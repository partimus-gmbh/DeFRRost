# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnTold(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_told"


RULES = [
    "no binding is given an input it refuses",
    "what is applied is applied to the instance it names",
    "what is applied is applied to the life of the instance that it was told for",
    "nothing of a session is applied that is read behind the next one's connect",
    "no add of a session is applied behind its close",
    "bgpd tells nothing of what is not published",
    "an L3VNI that ends without its VRF has no next hop",
    "at rest zebra has what bgpd means, and nothing else",
    "at rest a route holds its next hop exactly if it is there",
    "the daemons come to rest",
]
BOTH = [
    "the name is not compared",
    "the queue holds the VNI alone",
    "the queue compares the name and not the incarnation",
    "the incarnation is that of the instance and not of the inventory",
    "the queue does not ask for the EVPN VRF",
]
BRIDGE_DOMAIN = [
    "no recall at zebra's delete",
    "the recall in front of what waits",
    "the two halves of the recall exchanged",
]
SESSION = [
    "an old session is heard",
    "an old session is heard again when the newest closes first",
    "what waits has no session",
]
L3VNI = [
    "a next hop's message asks for the VRF of its header",
    "the queue loses the next hops of a VRF that goes",
    "a next hop is applied through the VRF",
    "the end of a publication leaves a next hop that a path still has",
    "an add asks for no publication",
    "an L3VNI without a VRF takes a next hop",
    "a delete takes the hold of a route too",
]
FAULTS = {
    "the tenant": BOTH + BRIDGE_DOMAIN + SESSION,
    "the L3VNI": BOTH + SESSION + L3VNI,
}

# in the order the program prints them
for run in ["the tenant", "the domain", "the bridge domain", "the VNI", "the L3VNI"]:
    for rule in RULES:
        TestBgpEvpnTold.okfail("told, %s, %s" % (run, rule))
    for fault in FAULTS.get(run, []):
        TestBgpEvpnTold.okfail("told, %s, planted, %s" % (run, fault))
TestBgpEvpnTold.exit_cleanly()
